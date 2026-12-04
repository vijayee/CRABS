//
// Created by victor on 5/1/25.
//

#include "cli.h"
#include "../Util/allocator.h"
#include "../Serialization/serialization.h"
#include "../StateMachine/state_machine.h"
#include "../Raft/raft_module.h"
#include "../Compaction/compaction_engine.h"
#include "../Compaction/crdt_compaction.h"
#include <openssl/crypto.h>
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

// ============================================================
// Hex encode/decode utilities
// ============================================================

static int _hex_val(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

cli_result_e cli_hex_to_bytes(const char* hex, uint8_t* out, size_t out_len) {
  if (hex == NULL || out == NULL) return CLI_ERR_ARGS;
  size_t hex_len = strlen(hex);
  if (hex_len != out_len * 2) return CLI_ERR_ARGS;
  for (size_t i = 0; i < out_len; i++) {
    int hi = _hex_val(hex[i * 2]);
    int lo = _hex_val(hex[i * 2 + 1]);
    if (hi < 0 || lo < 0) return CLI_ERR_ARGS;
    out[i] = (uint8_t)((hi << 4) | lo);
  }
  return CLI_OK;
}

void cli_bytes_to_hex(const uint8_t* bytes, size_t len, char* out) {
  static const char hex_chars[] = "0123456789abcdef";
  for (size_t i = 0; i < len; i++) {
    out[i * 2]     = hex_chars[(bytes[i] >> 4) & 0x0F];
    out[i * 2 + 1] = hex_chars[bytes[i] & 0x0F];
  }
  out[len * 2] = '\0';
}

// ============================================================
// Error and state string utilities
// ============================================================

const char* cli_error_string(crabs_error_e err) {
  switch (err) {
    case CRABS_SUCCESS:                    return "success";
    case CRABS_ERR_PROTOCOL_VIOLATION:     return "protocol_violation";
    case CRABS_ERR_LOCK_TOKEN_MISMATCH:    return "lock_token_mismatch";
    case CRABS_ERR_LOCK_OWNER_MISMATCH:    return "lock_owner_mismatch";
    case CRABS_ERR_LOCK_CONTENTION:        return "lock_contention";
    case CRABS_ERR_LOCK_NOT_EXPIRED:       return "lock_not_expired";
    case CRABS_ERR_MAX_EXTENSIONS_REACHED: return "max_extensions_reached";
    case CRABS_ERR_FORCE_UNLOCK_DISABLED:  return "force_unlock_disabled";
    case CRABS_ERR_UNAUTHORIZED:           return "unauthorized";
    case CRABS_ERR_KEY_STALE:             return "key_stale";
    case CRABS_ERR_USER_NOT_FOUND:        return "user_not_found";
    case CRABS_ERR_USER_SUSPENDED:        return "user_suspended";
    case CRABS_ERR_INVARIANT_VIOLATED:    return "invariant_violated";
    case CRABS_ERR_RESOURCE_NOT_FOUND:    return "resource_not_found";
    case CRABS_ERR_DUPLICATE_OPERATION:   return "duplicate_operation";
    case CRABS_ERR_TYPE_MISMATCH:        return "type_mismatch";
    case CRABS_ERR_ALREADY_PERFORMED:    return "already_performed";
    case CRABS_ERR_ALREADY_EXECUTED:     return "already_executed";
    case CRABS_ERR_CONDITION_NOT_MET:    return "condition_not_met";
    case CRABS_ERR_TRACKER_NOT_FOUND:    return "tracker_not_found";
    case CRABS_ERR_FLAG_NOT_FOUND:       return "flag_not_found";
    case CRABS_ERR_SERIALIZATION_ERROR:   return "serialization_error";
    case CRABS_ERR_CRYPTOGRAPHIC_ERROR:   return "cryptographic_error";
    case CRABS_ERR_INTERNAL:              return "internal_error";
    case CRABS_ERR_OOM:                   return "out_of_memory";
    case CRABS_ERR_INVALID_PARAM:         return "invalid_param";
    case CRABS_ERR_NOT_ITEM_WRITER:       return "not_item_writer";
    case CRABS_ERR_SEQ_MISMATCH:          return "seq_mismatch";
    case CRABS_ERR_FORK_DETECTED:         return "fork_detected";
    case CRABS_ERR_ORDERING_PATH:         return "ordering_path";
    case CRABS_ERR_QUARANTINED:           return "quarantined";
    default:                              return "unknown";
  }
}

const char* cli_protocol_state_string(protocol_state_e state) {
  switch (state) {
    case PROTOCOL_IDLE:     return "idle";
    case PROTOCOL_LOCKED:   return "locked";
    case PROTOCOL_MODIFIED: return "modified";
    case PROTOCOL_VERIFIED: return "verified";
    case PROTOCOL_ERROR:    return "error";
    default:                return "unknown";
  }
}

// Write-domain pill words (write-domains v1): the short labels the item
// list/info and devtools pill render — "free"/"sovereign"/"group".
static const char* _write_domain_word(crabs_write_domain_e domain) {
  switch (domain) {
    case CRABS_DOMAIN_FREE_MERGE:    return "free";
    case CRABS_DOMAIN_SOVEREIGN:     return "sovereign";
    case CRABS_DOMAIN_GROUP_ORDERED: return "group";
    default:                         return "unknown";
  }
}

// ============================================================
// Node Lifecycle
// ============================================================

// Forward declarations: the signed-op submission tail (shared by
// cli_cmd_op_submit and the audit M-10/M-11 administrative commands) lives
// in the Operation Submission section below; the administrative command
// bodies earlier in this file call it through these.
static uint64_t     _op_next_lamport_time(state_t* state,
                                            const char* signer_id);
static crabs_error_e _op_sign_and_execute(cli_node_t* node, operation_t* op);
static crabs_error_e _cli_submit_admin_op(cli_node_t* node, const char* type,
                                            const uint8_t* payload,
                                            size_t payload_len);

cli_node_t* cli_node_create(void) {
  cli_node_t* node = get_clear_memory(sizeof(cli_node_t));
  node->state = NULL;
  node->attr_machine = NULL;
  node->abe_mk = NULL;
  node->node_key = NULL;
  node->initialized = false;
  node->time_source_mode = CLI_TIME_SOURCE_SYSTEM;
  node->https_url[0] = '\0';
  node->https_source = NULL;
  return node;
}

// Internal: release the node-resident machine blueprint draft (lineage v1.7).
// A no-op when no draft is open; the pointer is always NULL afterwards.
static void cli_node_blueprint_clear(cli_node_t* node) {
  if (node == NULL || node->blueprint_draft == NULL) return;
  machine_blueprint_destroy(node->blueprint_draft);
  node->blueprint_draft = NULL;
}

void cli_node_destroy(cli_node_t* node) {
  if (node == NULL) return;
  // The node owns the HTTPS time-source ops but the current state's HLC holds
  // a raw, non-owning pointer to it (state_set_time_source). Detach it from
  // the live state FIRST, then destroy the ops, before the state itself is
  // destroyed below — nothing may observe a dangling ops pointer.
  if (node->https_source != NULL) {
    if (node->attr_machine != NULL) {
      state_set_time_source(&node->attr_machine->base_state, NULL);
    } else if (node->state != NULL) {
      state_set_time_source(node->state, NULL);
    }
    crabs_time_source_destroy(node->https_source);
    node->https_source = NULL;
  }
  cli_node_blueprint_clear(node);
  if (node->state_sig_payload != NULL) {
    free(node->state_sig_payload);
    node->state_sig_payload = NULL;
    node->state_sig_payload_len = 0;
    node->state_sig_pending = false;
  }
  if (node->state_sig_signature != NULL) {
    OPENSSL_cleanse(node->state_sig_signature, node->state_sig_signature_len);
    free(node->state_sig_signature);
    node->state_sig_signature = NULL;
    node->state_sig_signature_len = 0;
    node->state_sig_scheme = SCHEME_UNSPECIFIED;
  }
  if (node->attr_machine != NULL) {
    attribute_machine_destroy(node->attr_machine);
  } else if (node->state != NULL) {
    state_destroy(node->state);
  }
  if (node->abe_mk != NULL) crypto_abe_master_key_destroy(node->abe_mk);
  // Free per-user custodied keys, skipping the admin key (node_key), which
  // is freed separately below (the admin keyring entry aliases node_key).
  // P2 Task 5: scheme-tagged heap custody cleanses its raw secret.
  for (uint32_t i = 0; i < node->keyring_count; i++) {
    if (node->keyring[i].key != NULL && node->keyring[i].key != node->node_key) {
      crypto_ecdsa_keypair_destroy(node->keyring[i].key);
    }
    if (node->keyring[i].scheme_sk != NULL) {
      OPENSSL_cleanse(node->keyring[i].scheme_sk, node->keyring[i].scheme_sk_len);
      free(node->keyring[i].scheme_sk);
      node->keyring[i].scheme_sk = NULL;
      node->keyring[i].scheme_sk_len = 0;
      node->keyring[i].sig_scheme = SCHEME_UNSPECIFIED;
    }
  }
  if (node->node_key != NULL) crypto_ecdsa_keypair_destroy(node->node_key);
  OPENSSL_cleanse(node->seal_key, sizeof(node->seal_key));
  free(node);
}

// Re-apply the node's session-scoped time-source selection to the CURRENT
// state. init/load/load-sealed recreate or swap the node's state_t, so a
// configured HTTPS source must be re-attached after each — otherwise the
// machine silently falls back to the system clock. Idempotent: in HTTPS mode
// a fresh ops object replaces the old one (its monotonic anchor belongs to
// the old state's lifetime anyway); in SYSTEM mode any existing ops are
// detached and destroyed. No-op until the node is initialized.
static void _cli_apply_time_source(cli_node_t* node) {
  if (node == NULL || !node->initialized || node->attr_machine == NULL) return;
  state_t* state = &node->attr_machine->base_state;

  if (node->time_source_mode == CLI_TIME_SOURCE_HTTPS) {
    // Creator-defaults subtlety (time_source.c _create): a NON-NULL config's
    // scalar fields are used AS-IS — 0 is meaningful (resync 0 = re-query on
    // every call; max_skew 0 disables the plausibility check), NOT the
    // documented defaults. The documented defaults apply only when the whole
    // config is NULL. So either pass NULL config (all defaults, default
    // endpoint) or spell the CRABS_TIME_SOURCE_DEFAULT_* values out — an
    // all-zero config would be a very different, much chattier source. Only
    // server_url maps NULL -> the default endpoint inside a non-NULL config.
    crabs_time_source_config_t config;
    config.server_url = node->https_url[0] != '\0' ? node->https_url : NULL;
    config.resync_interval_ms = CRABS_TIME_SOURCE_DEFAULT_RESYNC_MS;
    config.timeout_ms = CRABS_TIME_SOURCE_DEFAULT_TIMEOUT_MS;
    config.max_skew_ms = CRABS_TIME_SOURCE_DEFAULT_MAX_SKEW_MS;
    crabs_time_source_ops_t* fresh = crabs_time_source_https_create(&config);
    if (fresh == NULL) {
      // Source creation failed. Accurate behavior statement (A11-L8): a NULL
      // ops pointer is NOT a lockdown — the state's time reads simply fall
      // back to the SYSTEM-clock behavior (halc reads the platform clock when
      // no ops are attached). R7-02's fail-closed rule governs a LIVE HTTPS
      // source whose fetches fail, not this allocation path. So the failure
      // mode here is fail-closed-TO-THE-FALLBACK: no stale ops survive and no
      // half-built HTTPS config pretends to authenticate, but the machine
      // silently rides the unauthenticated system clock. The interactive
      // setter caller (cli_cmd_time_source_https) notices
      // node->https_source == NULL and reverts the node's mode/url honestly,
      // so `time-source show` never misreports there; the init/load/
      // load-sealed re-apply paths leave the node's mode label claiming HTTPS
      // while the machine actually runs the fallback until the next explicit
      // time-source selection (a latent observability gap on allocation
      // failure; allocation failure is the ONLY failing step here).
      state_set_time_source(state, NULL);
      crabs_time_source_destroy(node->https_source);
      node->https_source = NULL;
      fprintf(stderr, "ERROR: could not create the HTTPS time source\n");
      return;
    }
    state_set_time_source(state, fresh);
    crabs_time_source_destroy(node->https_source);
    node->https_source = fresh;
  } else {
    state_set_time_source(state, NULL);
    crabs_time_source_destroy(node->https_source);
    node->https_source = NULL;
  }
}

cli_result_e cli_node_init(cli_node_t* node, const char* admin_id) {
  // Legacy entry point: behavior-preserving secp256k1 mint (P2 Task 5; the
  // default node key scheme STAYS secp256k1 because the fixed-wire artifact
  // families — attestations, tombstones, genesis signatures, key envelopes —
  // refuse non-secp256k1 identities, so a P-384 default would silently break
  // the rotate/attest workflows existing CLI machines rely on).
  return cli_node_init_ex(node, admin_id, ECDSA_SECP256K1);
}

cli_result_e cli_node_init_ex(cli_node_t* node, const char* admin_id,
                              signature_scheme_e node_key_scheme) {
  if (node == NULL || admin_id == NULL) return CLI_ERR_ARGS;
  if (node->initialized) return CLI_ERR_ARGS;

  // The node keeps NO second master key instance. attribute_machine_create
  // generates the one live ABE master key on base_state.abe_mk; keeping a
  // node-level copy would create a second, unrelated MSK domain (envelope
  // creation and op verification would disagree about the keyspace).
  if (node_key_scheme == ECDSA_SECP256K1) {
    // Legacy shape: ecdsa keypair custody, fixed-slot bootstrap admin with an
    // EMPTY keyring (the R7-04 legacy op path stays usable).
    node->node_key = crypto_ecdsa_generate();
    if (node->node_key == NULL) return CLI_ERR_EXEC;

    node->attr_machine = attribute_machine_create(admin_id, node->node_key->public_key);
    if (node->attr_machine == NULL) {
      crypto_ecdsa_keypair_destroy(node->node_key);
      node->node_key = NULL;
      return CLI_ERR_EXEC;
    }

    // Wire up back-pointer so state_machine_execute can find the attribute machine
    node->attr_machine->base_state.attr_machine = node->attr_machine;

    // Set node key on state for envelope signing. This also syncs the state's
    // runtime crypto_config.sig_write_scheme to the identity scheme.
    crabs_error_e err = state_set_node_key(&node->attr_machine->base_state,
                                             node->node_key->private_key,
                                             node->node_key->public_key);
    if (err != CRABS_SUCCESS) {
      attribute_machine_destroy(node->attr_machine);
      node->attr_machine = NULL;
      crypto_ecdsa_keypair_destroy(node->node_key);
      node->node_key = NULL;
      return CLI_ERR_EXEC;
    }

    // Custody the bootstrap admin's signing key under their user id so the
    // CLI signs admin operations with the admin's key (audit M-17).
    cli_node_add_user_key(node, admin_id, node->node_key);
  } else {
    // P2 Task 5 opt-in shape (p384|mldsa65): mint through the dispatch layer
    // and validate the advertised identity before anything is custodyed. The
    // bootstrap admin is registered WITHOUT the legacy fixed slot (zeroed) —
    // its identity lives in the keyring, so admin ops sign scheme-tagged and
    // verify through the v2 scheme-aware path.
    const uint32_t scheme_sk_len = crypto_dispatch_secret_key_size(node_key_scheme);
    const uint32_t scheme_pk_len = crypto_dispatch_public_key_size(node_key_scheme);
    if (scheme_sk_len == 0 || scheme_pk_len == 0) return CLI_ERR_ARGS;
    uint8_t* secret_key = get_memory(scheme_sk_len);
    uint8_t* public_key = get_memory(scheme_pk_len);
    if (secret_key == NULL || public_key == NULL) {
      if (secret_key != NULL) {
        OPENSSL_cleanse(secret_key, scheme_sk_len);
        free(secret_key);
      }
      free(public_key);
      return CLI_ERR_EXEC;
    }
    uint32_t minted_sk_len = 0;
    uint32_t minted_pk_len = 0;
    crabs_error_e mint_err = crypto_dispatch_keygen(
        node_key_scheme,
        public_key, scheme_pk_len, &minted_pk_len,
        secret_key, scheme_sk_len, &minted_sk_len);
    if (mint_err != CRABS_SUCCESS ||
        minted_sk_len != crypto_dispatch_secret_key_size(node_key_scheme) ||
        minted_pk_len != crypto_dispatch_public_key_size(node_key_scheme)) {
      OPENSSL_cleanse(secret_key, scheme_sk_len);
      free(secret_key);
      free(public_key);
      return CLI_ERR_EXEC;
    }

    node->attr_machine = attribute_machine_create_ex(admin_id, node_key_scheme,
                                                     public_key, minted_pk_len);
    if (node->attr_machine == NULL) {
      OPENSSL_cleanse(secret_key, scheme_sk_len);
      free(secret_key);
      free(public_key);
      return CLI_ERR_EXEC;
    }
    node->attr_machine->base_state.attr_machine = node->attr_machine;

    // Install the identity AND sync the state's crypto_config.sig_write_scheme
    // to it (state_set_node_key_ex does the sync).
    crabs_error_e err = state_set_node_key_ex(
        &node->attr_machine->base_state,
        node_key_scheme, secret_key, minted_sk_len,
        public_key, minted_pk_len);
    if (err != CRABS_SUCCESS) {
      attribute_machine_destroy(node->attr_machine);
      node->attr_machine = NULL;
      OPENSSL_cleanse(secret_key, scheme_sk_len);
      free(secret_key);
      free(public_key);
      return CLI_ERR_EXEC;
    }

    // Custody the identity for op signing, then release this scratch copy of
    // the secret (custody holds its own cleansed-on-destroy deep copy).
    cli_result_e custody_status = cli_node_add_user_key_ex(
        node, admin_id, node_key_scheme, secret_key, minted_sk_len);
    OPENSSL_cleanse(secret_key, scheme_sk_len);
    free(secret_key);
    free(public_key);
    if (custody_status != CLI_OK) {
      // Keyring-full/refused custody leaves a half-built machine behind with
      // initialized == false — destroy it so a retry does not leak it (same
      // cleanup shape as the state_set_node_key_ex failure above).
      attribute_machine_destroy(node->attr_machine);
      node->attr_machine = NULL;
      return custody_status;
    }
  }

  node->initialized = true;
  // Audit M-10/M-11: the executor refuses any op type without a registered
  // policy, so a fresh machine needs the default authorization policies for
  // the administrative built-in ops the CLI now submits signed (compact /
  // add item / add policy / define op type / grant / revoke / suspend).
  state_machine_seed_admin_builtin_policies(&node->attr_machine->base_state);
  // A pre-seeded session time-source selection survives the state creation.
  _cli_apply_time_source(node);
  return CLI_OK;
}

// Per-user key custody (audit M-17).
cli_result_e cli_node_add_user_key(cli_node_t* node, const char* user_id,
                                     ecdsa_keypair_t* key) {
  if (node == NULL || user_id == NULL || key == NULL) return CLI_ERR_ARGS;
  for (uint32_t i = 0; i < node->keyring_count; i++) {
    if (strcmp(node->keyring[i].user_id, user_id) == 0) {
      // Audit H-F: never destroy an entry that aliases node->node_key — that
      // leaves a dangling pointer dereferenced by cli_cmd_key_revoke and
      // double-freed by cli_node_destroy. Only destroy a genuinely distinct
      // previous key.
      if (node->keyring[i].key != NULL &&
          node->keyring[i].key != key &&
          node->keyring[i].key != node->node_key) {
        crypto_ecdsa_keypair_destroy(node->keyring[i].key);
      }
      node->keyring[i].key = key;
      return CLI_OK;
    }
  }
  if (node->keyring_count >= CRABS_CLI_KEYRING_MAX) return CLI_ERR_EXEC;
  strncpy(node->keyring[node->keyring_count].user_id, user_id, CRABS_MAX_USER_ID - 1);
  node->keyring[node->keyring_count].user_id[CRABS_MAX_USER_ID - 1] = '\0';
  node->keyring[node->keyring_count].key = key;
  node->keyring_count++;
  return CLI_OK;
}

// P2 Task 5: scheme-tagged custody for a non-secp256k1 signer key.
cli_result_e cli_node_add_user_key_ex(cli_node_t* node, const char* user_id,
                                      signature_scheme_e sig_scheme,
                                      const uint8_t* signing_key,
                                      uint32_t signing_key_len) {
  if (node == NULL || user_id == NULL || signing_key == NULL) {
    return CLI_ERR_ARGS;
  }
  // Only the non-secp schemes take this path; the secp shape belongs to
  // cli_node_add_user_key (its keypair custody cannot coexist with a heap
  // scheme_sk in one entry).
  if (sig_scheme == ECDSA_SECP256K1) return CLI_ERR_ARGS;
  if (signing_key_len != crypto_dispatch_secret_key_size(sig_scheme)) {
    return CLI_ERR_ARGS;
  }
  uint8_t* secret_copy = get_memory(signing_key_len);
  if (secret_copy == NULL) return CLI_ERR_EXEC;
  memcpy(secret_copy, signing_key, signing_key_len);

  // Replace an existing non-secp entry for the same user (cleanse + free the
  // previous secret); refuse to touch a legacy keypair custody entry.
  for (uint32_t entry_index = 0; entry_index < node->keyring_count; entry_index++) {
    if (strcmp(node->keyring[entry_index].user_id, user_id) != 0) continue;
    if (node->keyring[entry_index].key != NULL ||
        node->keyring[entry_index].scheme_sk == NULL) {
      // Legacy custody shape cannot be replaced here — mixed-shape entries
      // would make the destroy paths ambiguous.
      OPENSSL_cleanse(secret_copy, signing_key_len);
      free(secret_copy);
      return CLI_ERR_ARGS;
    }
    OPENSSL_cleanse(node->keyring[entry_index].scheme_sk,
                    node->keyring[entry_index].scheme_sk_len);
    free(node->keyring[entry_index].scheme_sk);
    node->keyring[entry_index].scheme_sk = secret_copy;
    node->keyring[entry_index].scheme_sk_len = signing_key_len;
    node->keyring[entry_index].sig_scheme = sig_scheme;
    return CLI_OK;
  }

  if (node->keyring_count >= CRABS_CLI_KEYRING_MAX) {
    OPENSSL_cleanse(secret_copy, signing_key_len);
    free(secret_copy);
    return CLI_ERR_EXEC;
  }
  strncpy(node->keyring[node->keyring_count].user_id, user_id, CRABS_MAX_USER_ID - 1);
  node->keyring[node->keyring_count].user_id[CRABS_MAX_USER_ID - 1] = '\0';
  node->keyring[node->keyring_count].key = NULL;
  node->keyring[node->keyring_count].sig_scheme = sig_scheme;
  node->keyring[node->keyring_count].scheme_sk = secret_copy;
  node->keyring[node->keyring_count].scheme_sk_len = signing_key_len;
  node->keyring_count++;
  return CLI_OK;
}

// P2 Task 5: resolve a user's custodied signing key in either shape (legacy
// keypair -> ECDSA_SECP256K1; heap scheme_sk -> its tagged scheme). Returns
// false when the user has no custody at all (the op stays unsigned and the
// executor rejects it fail-closed).
static bool _cli_custody_resolve(cli_node_t* node, const char* user_id,
                                 signature_scheme_e* scheme_out,
                                 const uint8_t** secret_out,
                                 uint32_t* secret_len_out) {
  if (node == NULL || user_id == NULL) return false;
  for (uint32_t entry_index = 0; entry_index < node->keyring_count; entry_index++) {
    if (strcmp(node->keyring[entry_index].user_id, user_id) != 0) continue;
    if (node->keyring[entry_index].scheme_sk != NULL) {
      *scheme_out = node->keyring[entry_index].sig_scheme;
      *secret_out = node->keyring[entry_index].scheme_sk;
      *secret_len_out = node->keyring[entry_index].scheme_sk_len;
      return true;
    }
    if (node->keyring[entry_index].key != NULL) {
      *scheme_out = ECDSA_SECP256K1;
      *secret_out = node->keyring[entry_index].key->private_key;
      *secret_len_out = 32;
      return true;
    }
  }
  return false;
}

ecdsa_keypair_t* cli_node_get_user_key(cli_node_t* node, const char* user_id) {
  if (node == NULL || user_id == NULL) return NULL;
  for (uint32_t i = 0; i < node->keyring_count; i++) {
    if (strcmp(node->keyring[i].user_id, user_id) == 0) {
      return node->keyring[i].key;
    }
  }
  return NULL;
}

cli_result_e cli_node_load(cli_node_t* node, const char* path) {
  if (node == NULL || path == NULL) return CLI_ERR_ARGS;
  if (node->initialized) return CLI_ERR_ARGS;

  // A prior load attempt that failed after the signed parse would have left
  // pending signature data behind; release it before repopulating.
  if (node->state_sig_pending) {
    free(node->state_sig_payload);
    node->state_sig_payload = NULL;
    node->state_sig_payload_len = 0;
    free(node->state_sig_signature);
    node->state_sig_signature = NULL;
    node->state_sig_signature_len = 0;
    node->state_sig_scheme = SCHEME_UNSPECIFIED;
    node->state_sig_pending = false;
  }

  FILE* f = fopen(path, "rb");
  if (f == NULL) return CLI_ERR_IO;

  fseek(f, 0, SEEK_END);
  long fsize = ftell(f);
  fseek(f, 0, SEEK_SET);

  if (fsize <= 0) {
    fclose(f);
    return CLI_ERR_IO;
  }

  size_t file_len = (size_t)fsize;
  uint8_t* data = get_memory(file_len);
  if (fread(data, 1, file_len, f) != file_len) {
    free(data);
    fclose(f);
    return CLI_ERR_IO;
  }
  fclose(f);

  // Audit M-1: the SHA-256 inside a state blob is an integrity check, not
  // authentication — an attacker who can write the file can recompute it.
  // cli_node_save emits node-key-signed blobs (payload + ECDSA signature
  // trailer), so try the signed parse first and keep the pending signature
  // for cli_node_load_key to verify once the operator imports the trusted
  // private key. Legacy unsigned blobs are still accepted (back-compat) with
  // a loud warning, because the formats are distinguishable: an unsigned
  // blob fails the checksum when parsed with the trailer stripped, and a
  // signed blob fails it when parsed with the trailer included.
  state_t* loaded = NULL;
  // Audit: each load re-evaluates snapshot authenticity from scratch.
  node->loaded_unauthenticated = false;
  node->unauth_warning_shown = false;
  const uint8_t* load_seal_key =
      node->seal_key_valid ? node->seal_key : NULL;
  // Snapshot v20: the trailer shape follows the payload's serial version —
  // v20 carries scheme(1) + len(4le) + sig; v19 and earlier the fixed 64-byte
  // ECDSA slot. The trailer view resolves the payload/trailer split for both
  // shapes (a too-short or inconsistent split reports "no trailer", which
  // routes the file through the unsigned parse below — the pre-v20
  // distinguishability contract is unchanged).
  crabs_state_signature_view_t trailer_view;
  if (crabs_state_signed_trailer_view(data, file_len, &trailer_view)) {
    bool authority_restored = false;
    bool msk_section_present = false;
    loaded = crabs_deserialize_state_keys_reported(
        data, trailer_view.payload_len, load_seal_key,
        &authority_restored, &msk_section_present);
    if (loaded != NULL && msk_section_present && !authority_restored) {
      fprintf(stderr,
              "WARNING: this snapshot's master secret key could NOT be "
              "restored (wrong or missing seal key) — a FRESH authority was "
              "created; re-enroll via 'state migrate' instead of trusting "
              "signatures against this authority\n");
    }
    if (loaded != NULL) {
      uint8_t* payload_copy = get_memory(trailer_view.payload_len);
      uint8_t* signature_copy =
          get_memory(trailer_view.sig_len);
      if (payload_copy == NULL || signature_copy == NULL) {
        free(payload_copy);
        free(signature_copy);
        state_destroy(loaded);
        free(data);
        return CLI_ERR_EXEC;
      }
      memcpy(payload_copy, data, trailer_view.payload_len);
      memcpy(signature_copy, trailer_view.sig, trailer_view.sig_len);
      node->state_sig_payload = payload_copy;
      node->state_sig_payload_len = trailer_view.payload_len;
      node->state_sig_signature = signature_copy;
      node->state_sig_signature_len = trailer_view.sig_len;
      node->state_sig_scheme = trailer_view.sig_scheme;
      node->state_sig_pending = true;
      fprintf(stderr,
              "WARNING: state file carries a node-key signature that has NOT "
              "been verified yet — run 'key import' with the node private key "
              "to authenticate this snapshot before trusting it\n");
    }
  }
  if (loaded == NULL) {
    bool authority_restored = false;
    bool msk_section_present = false;
    loaded = crabs_deserialize_state_keys_reported(
        data, file_len, load_seal_key,
        &authority_restored, &msk_section_present);
    if (loaded != NULL && msk_section_present && !authority_restored) {
      fprintf(stderr,
              "WARNING: this snapshot's master secret key could NOT be "
              "restored (wrong or missing seal key) — a FRESH authority was "
              "created; re-enroll via 'state migrate' instead of trusting "
              "signatures against this authority\n");
    }
    if (loaded != NULL) {
      // Audit: the fallback parsed an UNSIGNED blob. Its provenance is
      // unauthenticated — mark the node so cli_node_save refuses to re-sign
      // it until the operator acknowledges via 'state accept-unverified'.
      node->loaded_unauthenticated = true;
      fprintf(stderr,
              "WARNING: state file is unsigned — it carries no node-key "
              "signature and is NOT authenticated; verify its provenance "
              "before trusting it. Saving is disabled until you run "
              "'state accept-unverified'\n");
    }
  }
  free(data);

  if (loaded == NULL) return CLI_ERR_EXEC;

  node->node_key = crypto_ecdsa_generate();
  if (node->node_key == NULL) {
    // Keygen failure must not proceed to a NULL dereference in
    // state_set_node_key below, and the loaded state (shell or bare) still
    // owns its items/registry — release it here.
    state_destroy(loaded);
    return CLI_ERR_EXEC;
  }

  // v10: when the blob carried a user registry, the deserializer returns an
  // attribute-machine SHELL (base_state is the first member of
  // attribute_machine_t, so the returned state pointer IS the shell
  // allocation) with the registry already spliced in — adopt it directly,
  // no re-wiring. An identifiable shell has base_state.attr_machine
  // pointing back at its own allocation; a bare state (empty registry or a
  // pre-v10 blob) keeps attr_machine NULL and is wrapped the legacy way.
  if (loaded->attr_machine != NULL &&
      loaded->attr_machine == (attribute_machine_t*)loaded) {
    // Adopt the shell wholesale.
    node->attr_machine = (attribute_machine_t*)loaded;
    node->attr_machine->base_state.attr_machine = node->attr_machine;
  } else {
    // Bare state: build the wrapping attribute machine. The shallow copy
    // transfers ownership of items/policies/log/etc.; the source state
    // struct itself carries no embedded registry to leak.
    node->attr_machine = get_clear_memory(sizeof(attribute_machine_t));
    node->attr_machine->base_state = *loaded;
    node->attr_machine->base_state.attr_machine = node->attr_machine;
    node->attr_machine->users = NULL;
    node->attr_machine->user_count = 0;
    node->attr_machine->current_time_ms = 0;
    free(loaded);
  }

  node->abe_mk = NULL;   // the single live authority is base_state.abe_mk

  state_set_node_key(&node->attr_machine->base_state,
                     node->node_key->private_key,
                     node->node_key->public_key);

  node->initialized = true;
  // Audit M-10/M-11: snapshots written before the administrative built-in
  // ops existed carry no policies for them; seed the missing defaults so a
  // reloaded machine can still take signed compact / item / policy / user
  // mutations (add-only — policies the snapshot carries win).
  state_machine_seed_admin_builtin_policies(&node->attr_machine->base_state);
  // The freshly-loaded state_t knows nothing of the session's time-source
  // selection — re-attach it (or it would silently revert to system clock).
  _cli_apply_time_source(node);
  return CLI_OK;
}

// Audit L5: 'key import -' reads the node private key hex from stdin so the
// key never appears in argv, the process list, or shell history. Returns a
// freshly allocated, NUL-terminated line trimmed to exactly expected_hex_len
// hex chars (64 for the legacy secp256k1 import; the scheme-exact width for
// a scheme-aware import), or NULL on read/parse failure (the line buffer is
// cleansed across the full getline width before free, so no byte ever
// escapes cleansing).
static char* _read_node_key_stdin_line(size_t expected_hex_len) {
  char* line = NULL;
  size_t line_capacity = 0;
  ssize_t line_length = getline(&line, &line_capacity, stdin);
  if (line_length < 0) {
    // getline can leave a partially-filled buffer behind on failure.
    if (line != NULL) {
      OPENSSL_cleanse(line, line_capacity);
      free(line);
    }
    return NULL;
  }
  const size_t raw_length = (size_t)line_length;
  while (line_length > 0 && isspace((unsigned char)line[line_length - 1])) {
    line[--line_length] = '\0';
  }
  // An embedded NUL (strlen shorter than the bytes getline returned) means
  // corrupt input; reject it so no key material hides beyond the terminator.
  if ((size_t)line_length != strlen(line)) {
    OPENSSL_cleanse(line, raw_length);
    free(line);
    return NULL;
  }
  if ((size_t)line_length != expected_hex_len) {
    OPENSSL_cleanse(line, raw_length);
    free(line);
    return NULL;
  }
  return line;
}

// Audit L-l: restore node-key custody after cli_node_load. The operator
// persists the node private key out-of-band and imports it here so the node
// can sign for the bootstrap admin again. If the loaded snapshot carried a
// node-key signature (audit M-1), the imported key must verify it before
// custody is granted; a verified signature also identifies the key as the
// snapshot's node key, so custody falls back to the bootstrap admin id when
// the deserialized state has no matching registered user.
// Audit L4: every exit path cleanses the decoded private key (and the stdin
// line buffer, when the '-' form supplied the hex) before returning.
// Phase 3b Task 5a: the legacy secp256k1 form delegates to cli_node_load_key_ex
// with the identity scheme named explicitly — byte-identical legacy behavior.
// The scheme-aware sibling below owns the p384/mldsa65 imports (see cli.h).

// The CLI's error-string rendering of a signature scheme id (the trailer-lift
// message names the scheme the operator must hold).
static void _cli_scheme_name(signature_scheme_e sig_scheme, char* out,
                             size_t out_cap) {
  const char* scheme_name = "unknown";
  switch (sig_scheme) {
    case ECDSA_SECP256K1: scheme_name = "secp256k1"; break;
    case ECDSA_P384:      scheme_name = "p384";      break;
    case DILITHIUM_3:     scheme_name = "mldsa65";   break;
    default: break;
  }
  snprintf(out, out_cap, "%s", scheme_name);
}

// Shared trailer gate of every import path: the loaded snapshot's pending
// node-key signature (audit M-1) only grants custody once the imported
// identity's public half verifies it. Snapshot v20 tags the trailer with its
// scheme, so verification proceeds ONLY when the trailer's scheme equals the
// imported identity's scheme — a cross-scheme import fails closed and the
// pending verification stays in place (the operator can retry with the right
// key rather than mis-verify). The trailer signature is verified through the
// scheme dispatcher at its registry-exact size. Returns true (clears the
// pending trailer and re-arms the log barriers) only on a verified match.
static bool _cli_import_verify_trailer(cli_node_t* node,
                                       signature_scheme_e sig_scheme,
                                       const uint8_t* public_half,
                                       uint32_t public_half_len) {
  if (node == NULL || public_half == NULL) return false;
  if (sig_scheme == SCHEME_UNSPECIFIED ||
      crypto_dispatch_signature_size(sig_scheme) == 0) {
    return false;
  }
  const bool trailer_matches_imported_key =
      node->state_sig_scheme == (uint8_t)sig_scheme &&
      node->state_sig_signature_len ==
          crypto_dispatch_signature_size(sig_scheme) &&
      node->state_sig_signature != NULL &&
      node->state_sig_payload != NULL;
  bool signature_ok = false;
  if (trailer_matches_imported_key) {
    if (sig_scheme == ECDSA_SECP256K1) {
      signature_ok = crypto_ecdsa_verify(public_half,
                                         node->state_sig_payload,
                                         node->state_sig_payload_len,
                                         node->state_sig_signature);
    } else {
      signature_ok =
          crypto_dispatch_verify(sig_scheme, public_half, public_half_len,
                                 node->state_sig_payload,
                                 node->state_sig_payload_len,
                                 node->state_sig_signature,
                                 node->state_sig_signature_len) ==
          CRABS_SUCCESS;
    }
  }
  if (!signature_ok) return false;

  free(node->state_sig_payload);
  node->state_sig_payload = NULL;
  node->state_sig_payload_len = 0;
  OPENSSL_cleanse(node->state_sig_signature, node->state_sig_signature_len);
  free(node->state_sig_signature);
  node->state_sig_signature = NULL;
  node->state_sig_signature_len = 0;
  node->state_sig_scheme = SCHEME_UNSPECIFIED;
  node->state_sig_pending = false;
  // Audit H-2: the verified trailer attests the snapshot's log, so its
  // entries re-arm as replay-watermark barriers. (Ops executed after the
  // load but before this verification are barrier=true already; merged-in
  // entries from the same window stay false — fail-closed.)
  state_restore_log_barriers(&node->attr_machine->base_state);
  return true;
}

cli_result_e cli_node_load_key(cli_node_t* node, const char* private_key_hex) {
  // Legacy entry point: behavior-preserving secp256k1 import (Phase 3b
  // Task 5a — the default 'key import <hex|->' syntax routes here). The
  // delegated ex path reproduces this shape exactly: derived 33-byte public
  // half, a pending ECDSA_SECP256K1 trailer gate, fixed-slot user matching
  // and the legacy keypair install.
  return cli_node_load_key_ex(node, ECDSA_SECP256K1, private_key_hex, NULL);
}

cli_result_e cli_node_load_key_ex(cli_node_t* node,
                                  signature_scheme_e sig_scheme,
                                  const char* private_key_hex,
                                  const char* public_key_hex) {
  if (node == NULL || private_key_hex == NULL) return CLI_ERR_ARGS;

  // Registry-exact secret/public sizes gate the scheme argument itself: an
  // unknown scheme resolves to zero-size properties and refuses here.
  const uint32_t secret_len = crypto_dispatch_secret_key_size(sig_scheme);
  const uint32_t public_len = crypto_dispatch_public_key_size(sig_scheme);
  if (secret_len == 0 || public_len == 0) return CLI_ERR_ARGS;

  char scheme_name[16];
  _cli_scheme_name(sig_scheme, scheme_name, sizeof(scheme_name));

  // The public half is DERIVED from the secret wherever the scheme allows
  // it; an explicit --public-key is meaningful only for a scheme without
  // derivation (ML-DSA-65). Refuse the explicit half for the derivable
  // schemes — the public half provably follows the secret there.
  if (public_key_hex != NULL &&
      (sig_scheme == ECDSA_SECP256K1 || sig_scheme == ECDSA_P384)) {
    fprintf(stderr,
            "ERROR: --public-key has no effect for a %s import (the public "
            "half is derived from the secret)\n",
            scheme_name);
    return CLI_ERR_ARGS;
  }

  // Audit L5 (stdin form): "-" pulls the key material out of argv entirely.
  char* key_line = NULL;
  size_t key_line_len = 0;
  if (strcmp(private_key_hex, "-") == 0) {
    key_line = _read_node_key_stdin_line((size_t)secret_len * 2);
    if (key_line == NULL) {
      fprintf(stderr,
              "ERROR: expected %u hex chars for the node private key on "
              "stdin\n",
              secret_len * 2u);
      return CLI_ERR_ARGS;
    }
    key_line_len = strlen(key_line);
    private_key_hex = key_line;
  }

  if (!node->initialized || node->attr_machine == NULL) {
    if (key_line != NULL) {
      OPENSSL_cleanse(key_line, key_line_len);
      free(key_line);
    }
    return CLI_ERR_NOT_INIT;
  }

  uint8_t priv[CRABS_MAX_SECRET_KEY];
  if (cli_hex_to_bytes(private_key_hex, priv, secret_len) != CLI_OK) {
    // cli_hex_to_bytes decodes incrementally; a failed parse can leave a
    // partial decode in priv — cleanse it and the stdin line copy.
    OPENSSL_cleanse(priv, sizeof(priv));
    fprintf(stderr,
            "ERROR: node private key must be exactly %u hex chars (the "
            "%u-byte %s secret)\n",
            secret_len * 2u, secret_len, scheme_name);
    if (key_line != NULL) {
      OPENSSL_cleanse(key_line, key_line_len);
      free(key_line);
    }
    return CLI_ERR_ARGS;
  }
  // The hex source is consumed; drop the stdin copy before continuing.
  if (key_line != NULL) {
    OPENSSL_cleanse(key_line, key_line_len);
    free(key_line);
  }

  uint8_t pub[CRABS_MAX_PUBLIC_KEY];
  if (sig_scheme == ECDSA_SECP256K1) {
    if (crypto_ecdsa_derive_public_key(priv, pub) != CRABS_SUCCESS) {
      OPENSSL_cleanse(priv, sizeof(priv));
      return CLI_ERR_EXEC;
    }
  } else if (sig_scheme == ECDSA_P384) {
    if (crypto_p384_derive_public_key(priv, pub) != CRABS_SUCCESS) {
      OPENSSL_cleanse(priv, sizeof(priv));
      return CLI_ERR_EXEC;
    }
  } else {
    // ML-DSA-65 (and any future scheme without public-half derivation):
    // the public half is operator-supplied, so the pairing must be proven,
    // not assumed — a valid PK (dispatch validator, below) that pairs with
    // a DIFFERENT secret would otherwise install a half-signing identity.
    uint8_t claimed_pub[CRABS_MAX_PUBLIC_KEY];
    if (public_key_hex == NULL ||
        cli_hex_to_bytes(public_key_hex, claimed_pub, public_len) != CLI_OK) {
      OPENSSL_cleanse(priv, sizeof(priv));
      fprintf(stderr,
              "ERROR: %s identity imports require --public-key with exactly "
              "%u hex chars (the %u-byte public half is not derivable from "
              "the secret)\n",
              scheme_name, public_len * 2u, public_len);
      return CLI_ERR_ARGS;
    }
    const bool public_half_valid = crypto_dispatch_validate_public_key(
        sig_scheme, claimed_pub, public_len);
    // Pairing probe (the Task-1 lineage idiom): sign a fixed probe message
    // with the imported secret and verify the probe under the claimed
    // public half. A scheme whose vtable refuses one direction fails closed.
    bool pairing_ok = false;
    if (public_half_valid) {
      static const uint8_t probe_message[] = "crabs node-key pairing probe";
      uint8_t probe_sig[CRABS_MAX_SIG_SIZE];
      uint32_t probe_sig_len = 0;
      if (crypto_dispatch_sign(sig_scheme, priv, secret_len,
                               probe_message, sizeof(probe_message) - 1,
                               probe_sig, sizeof(probe_sig),
                               &probe_sig_len) == CRABS_SUCCESS &&
          crypto_dispatch_verify(sig_scheme, claimed_pub, public_len,
                                 probe_message, sizeof(probe_message) - 1,
                                 probe_sig, probe_sig_len) == CRABS_SUCCESS) {
        pairing_ok = true;
      }
      OPENSSL_cleanse(probe_sig, sizeof(probe_sig));
    }
    if (!pairing_ok) {
      OPENSSL_cleanse(priv, sizeof(priv));
      fprintf(stderr,
              "ERROR: the supplied public half does not pair with the "
              "imported %s private key\n",
              scheme_name);
      return CLI_ERR_EXEC;
    }
    memcpy(pub, claimed_pub, public_len);
    OPENSSL_cleanse(claimed_pub, sizeof(claimed_pub));
  }

  // Audit M-1: a loaded snapshot carrying a node-key signature is only
  // authenticated once the imported key verifies that signature. Fail closed
  // on mismatch and leave the pending verification in place so the operator
  // can retry with the correct key.
  bool signature_verified = false;
  if (node->state_sig_pending) {
    if (!_cli_import_verify_trailer(node, sig_scheme, pub, public_len)) {
      OPENSSL_cleanse(priv, sizeof(priv));
      fprintf(stderr,
              "ERROR: state snapshot signature verification FAILED — the "
              "imported key did not sign this snapshot (the trailer scheme "
              "must match the imported %s key); refusing custody\n",
              scheme_name);
      return CLI_ERR_EXEC;
    }
    signature_verified = true;
    printf("State snapshot signature verified against the imported node key.\n");
  }

  // Find the registered user whose identity matches the imported key. A
  // freshly loaded node has no restored user registry in the legacy shape,
  // so for a snapshot whose signature the imported key just verified,
  // custody the key under the snapshot's bootstrap admin — the signature
  // proves the imported key is the node key that saved it.
  // secp256k1 matches the fixed 33-byte slot (the legacy registry shape);
  // every other scheme matches an ACTIVE keyring key of the imported
  // identity (the scheme-aware registry shape — snapshot v20 wires non-secp
  // identities through keyrings only).
  const char* custody_id = NULL;
  if (sig_scheme == ECDSA_SECP256K1) {
    for (user_t* user_entry = node->attr_machine->users;
         user_entry != NULL; user_entry = user_entry->next) {
      if (memcmp(user_entry->public_key, pub, 33) == 0) {
        custody_id = user_entry->user_id;
        break;
      }
    }
  } else {
    for (user_t* user_entry = node->attr_machine->users;
         user_entry != NULL; user_entry = user_entry->next) {
      for (user_key_t* registered = user_entry->keys; registered != NULL;
           registered = registered->next) {
        if (registered->status == KEY_ACTIVE &&
            (signature_scheme_e)registered->scheme == sig_scheme &&
            registered->public_key_len == public_len &&
            memcmp(registered->public_key, pub, public_len) == 0) {
          custody_id = user_entry->user_id;
          break;
        }
      }
      if (custody_id != NULL) break;
    }
  }
  if (custody_id == NULL && signature_verified &&
      node->attr_machine->base_state.config.bootstrap_admin[0] != '\0') {
    custody_id = node->attr_machine->base_state.config.bootstrap_admin;
  }
  if (custody_id == NULL) {
    OPENSSL_cleanse(priv, sizeof(priv));
    OPENSSL_cleanse(pub, sizeof(pub));
    return CLI_ERR_EXEC; // no matching user
  }

  if (sig_scheme == ECDSA_SECP256K1) {
    // Legacy shape: replace the node key with the imported one (the fixed
    // keypair custody + state install the pre-scheme-aware import used).
    if (node->node_key != NULL) crypto_ecdsa_keypair_destroy(node->node_key);
    node->node_key = get_clear_memory(sizeof(ecdsa_keypair_t));
    if (node->node_key == NULL) {
      OPENSSL_cleanse(priv, 32);
      return CLI_ERR_EXEC;
    }
    memcpy(node->node_key->private_key, priv, 32);
    memcpy(node->node_key->public_key, pub, 33);

    state_set_node_key(&node->attr_machine->base_state, priv, pub);
    // Custody the imported key under the matching user id.
    cli_node_add_user_key(node, custody_id, node->node_key);
  } else {
    // Scheme-aware shape (Phase 3b Task 5a): the state identity is the ONE
    // live signing identity (cli_node_init_ex's non-secp shape), so the
    // load-time legacy mint keypair loses its role and is released. Custody
    // is scheme-tagged (heap secret deep-copied, cleansed on release) under
    // the matching user id.
    if (node->node_key != NULL) {
      crypto_ecdsa_keypair_destroy(node->node_key);
      node->node_key = NULL;
    }
    crabs_error_e install_err = state_set_node_key_ex(
        &node->attr_machine->base_state,
        sig_scheme, priv, secret_len, pub, public_len);
    if (install_err != CRABS_SUCCESS) {
      OPENSSL_cleanse(priv, sizeof(priv));
      OPENSSL_cleanse(pub, sizeof(pub));
      return CLI_ERR_EXEC;
    }
    // Custody the imported secret under the matching user id (own cleansed
    // deep copy — the identity's state copy below never aliases it).
    cli_result_e custody_status = cli_node_add_user_key_ex(
        node, custody_id, sig_scheme, priv, secret_len);
    if (custody_status != CLI_OK) {
      OPENSSL_cleanse(priv, sizeof(priv));
      OPENSSL_cleanse(pub, sizeof(pub));
      return custody_status;
    }
  }
  OPENSSL_cleanse(priv, sizeof(priv));
  OPENSSL_cleanse(pub, sizeof(pub));
  return CLI_OK;
}

// Durability (v10): import the operator's at-rest seal key. Stored in
// memory only; never serialized anywhere. Re-import replaces the key
// wholesale (the raw bytes are overwritten in place).
cli_result_e cli_node_set_seal_key(cli_node_t* node, const char* key_hex) {
  if (node == NULL || key_hex == NULL) return CLI_ERR_ARGS;
  if (strlen(key_hex) != 64) {
    fprintf(stderr, "ERROR: seal key must be 64 hex chars (32 bytes)\n");
    return CLI_ERR_ARGS;
  }
  // Decode into a scratch buffer first: cli_hex_to_bytes writes
  // incrementally, so decoding straight into node->seal_key would mix old
  // and new bytes on a failed re-import while seal_key_valid stays true.
  uint8_t scratch[32];
  if (cli_hex_to_bytes(key_hex, scratch, 32) != CLI_OK) {
    OPENSSL_cleanse(scratch, sizeof(scratch));
    return CLI_ERR_ARGS;
  }
  memcpy(node->seal_key, scratch, sizeof(node->seal_key));
  OPENSSL_cleanse(scratch, sizeof(scratch));
  node->seal_key_valid = true;
  return CLI_OK;
}

cli_result_e cli_node_load_sealed(cli_node_t* node, const char* path,
                                    const char* key_hex) {
  if (node == NULL || path == NULL || key_hex == NULL) return CLI_ERR_ARGS;
  if (node->initialized) return CLI_ERR_ARGS;
  if (cli_node_set_seal_key(node, key_hex) != CLI_OK) return CLI_ERR_ARGS;

  cli_result_e result = cli_node_load(node, path);
  if (result != CLI_OK) {
    // Do not leave a half-imported seal key on a failed load.
    node->seal_key_valid = false;
    OPENSSL_cleanse(node->seal_key, sizeof(node->seal_key));
    return result;
  }
  // The seal key is KEPT in node storage after a successful load: the next
  // cli_node_save must seal the MSK under the same key.
  // Note: the session time-source selection is already re-applied — the state
  // swap happens inside cli_node_load, whose success path ends with
  // _cli_apply_time_source.
  return CLI_OK;
}

cli_result_e cli_node_save(cli_node_t* node, const char* path) {
  if (node == NULL || path == NULL || !node->initialized) return CLI_ERR_ARGS;

  // Audit M-1: do not persist a snapshot whose provenance is unverified —
  // saving would re-sign it with the ephemeral load-time node key, which no
  // operator holds. Import the node key first (cli_node_load_key).
  if (node->state_sig_pending) {
    fprintf(stderr,
            "ERROR: refusing to save — the loaded state signature has not "
            "been verified yet; run 'key import' with the node private key "
            "first\n");
    return CLI_ERR_EXEC;
  }

  // Audit: do not re-sign an UNSIGNED snapshot either — the operator's node
  // key would end up authenticating attacker-supplied state (signature
  // laundering). Require an explicit acknowledgment first.
  if (node->loaded_unauthenticated) {
    fprintf(stderr,
            "ERROR: refusing to save — the loaded state is unauthenticated "
            "(unsigned snapshot); run 'state accept-unverified' to "
            "acknowledge it first\n");
    return CLI_ERR_EXEC;
  }

  // Durability: refuse to persist without a seal key — an unsealed snapshot
  // silently loses the machine's authority (fresh MSK on reload).
  if (!node->seal_key_valid) {
    fprintf(stderr,
            "ERROR: refusing to save — no at-rest seal key imported; the "
            "machine's ABE master key would be lost. Run 'seal-key import "
            "<keyfile>' first\n");
    return CLI_ERR_EXEC;
  }

  // Audit M-1: sign the state blob with the node private key. The bare
  // SHA-256 checksum written by the unsigned serializer is integrity only —
  // an attacker who can write the file can recompute it.
  // Durability (v10): seal the MSK under the at-rest key, then append the
  // node-key signature over the sealed payload — the single centralized
  // crabs_serialize_state_sealed_signed composition.
  if (!node->attr_machine->base_state.node_key_valid) return CLI_ERR_EXEC;
  serialized_buffer_t* buf = crabs_serialize_state_sealed_signed(
      &node->attr_machine->base_state, node->seal_key);
  if (buf == NULL) return CLI_ERR_EXEC;

  FILE* f = fopen(path, "wb");
  if (f == NULL) {
    serialized_buffer_destroy(buf);
    return CLI_ERR_IO;
  }
  // A10-L8: the state blob embeds sealed key material — restrict to owner
  // despite umask. fchmod on the open descriptor avoids a pathname TOCTOU.
  if (fchmod(fileno(f), S_IRUSR | S_IWUSR) != 0) {
    fclose(f);
    serialized_buffer_destroy(buf);
    return CLI_ERR_EXEC;
  }

  size_t written = fwrite(buf->data, 1, buf->len, f);
  fclose(f);
  size_t total_len = buf->len;
  serialized_buffer_destroy(buf);

  if (written != total_len) return CLI_ERR_IO;
  return CLI_OK;
}

// ============================================================
// State Queries
// ============================================================

cli_result_e cli_cmd_state_show(cli_node_t* node) {
  if (node == NULL || !node->initialized) return CLI_ERR_NOT_INIT;
  state_t* state = &node->attr_machine->base_state;

  printf("State Version: %llu\n", (unsigned long long)state->version);
  uint32_t item_count = 0;
  data_item_t* item = state->items;
  while (item != NULL) {
    item_count++;
    item = item->next;
  }
  printf("  Data Items: %u\n", item_count);
  printf("  Policies: %u\n", state->policy_count);
  printf("  Log Entries: %llu\n", (unsigned long long)state->log_count);
  printf("  Triggers: %u\n", state->trigger_count);
  printf("  Node Key: %s\n", state->node_key_valid ? "initialized" : "not set");
  printf("  Users: %u\n", node->attr_machine->user_count);

  return CLI_OK;
}

cli_result_e cli_cmd_state_items(cli_node_t* node) {
  if (node == NULL || !node->initialized) return CLI_ERR_NOT_INIT;
  state_t* state = &node->attr_machine->base_state;

  data_item_t* item = state->items;
  if (item == NULL) {
    printf("No data items.\n");
    return CLI_OK;
  }

  printf("%-20s %-12s %-8s %s\n", "Name", "Type", "CRDT", "State");
  printf("%-20s %-12s %-8s %s\n", "----", "----", "----", "-----");
  while (item != NULL) {
    printf("%-20s 0x%02x        0x%02x      %s\n",
           item->name, item->type, item->crdt_type,
           cli_protocol_state_string(item->protocol_state));
    item = item->next;
  }
  return CLI_OK;
}

cli_result_e cli_cmd_state_policies(cli_node_t* node) {
  if (node == NULL || !node->initialized) return CLI_ERR_NOT_INIT;
  state_t* state = &node->attr_machine->base_state;

  if (state->policy_count == 0) {
    printf("No policies.\n");
    return CLI_OK;
  }

  printf("%-24s %s\n", "Operation", "Expression");
  printf("%-24s %s\n", "---------", "----------");
  for (uint32_t i = 0; i < state->policy_count; i++) {
    printf("%-24s %s\n", state->policies[i].operation, state->policies[i].expression);
  }
  return CLI_OK;
}

cli_result_e cli_cmd_state_config(cli_node_t* node) {
  if (node == NULL || !node->initialized) return CLI_ERR_NOT_INIT;
  machine_config_t* cfg = &node->attr_machine->base_state.config;

  printf("Machine Configuration:\n");
  printf("  max_lock_duration_ms: %llu\n", (unsigned long long)cfg->max_lock_duration_ms);
  printf("  max_lock_extensions:  %u\n", cfg->max_lock_extensions);
  printf("  allow_force_unlock:   %s\n", cfg->allow_force_unlock ? "true" : "false");
  printf("  bootstrap_admin:     %s\n", cfg->bootstrap_admin[0] ? cfg->bootstrap_admin : "(not set)");
  return CLI_OK;
}

// Audit: explicit operator acknowledgment of an unauthenticated (unsigned)
// snapshot. This is the gate release for cli_node_save — the operator
// accepts responsibility for the snapshot's provenance.
cli_result_e cli_cmd_state_accept_unverified(cli_node_t* node) {
  if (node == NULL || !node->initialized) return CLI_ERR_NOT_INIT;

  if (!node->loaded_unauthenticated) {
    printf("State is authenticated; nothing to acknowledge.\n");
    return CLI_OK;
  }

  node->loaded_unauthenticated = false;
  node->unauth_warning_shown = true;
  printf("Acknowledged: the loaded state snapshot was UNSIGNED and its "
         "provenance is UNVERIFIED — accepting it at the operator's "
         "discretion; saving will now sign this state with the node key.\n");
  return CLI_OK;
}

// ============================================================
// Machine Migration (v9 -> v10)
// ============================================================

// Durability (v10): a legacy (pre-v10) snapshot carries no user registry,
// so loading it restores the machine's substrate with an EMPTY registry —
// the recorded bootstrap_admin id is the only trace of who held authority.
// Re-run §8.3 genesis for that id: register the admin against the node's
// live public key and award role:admin (key_version=1, ACTIVE).
//
// The role attribute is written the way attribute_machine_create's genesis
// block writes it: register with NO initial attributes, then set "role:admin"
// on the user directly. register_user's R7-08 gate rightly refuses to mint
// privileged attributes from caller-supplied initial_attrs, and grant_role is
// admin-gated — circular here, because the empty registry has no admin to
// authorize the grant. Migration is the operator-commanded re-enrollment of
// the bootstrap id the snapshot itself records (the same construction genesis
// uses), not a caller minting privileges for an arbitrary user.
cli_result_e cli_cmd_machine_migrate(cli_node_t* node) {
  if (node == NULL || !node->initialized || node->attr_machine == NULL)
    return CLI_ERR_NOT_INIT;
  attribute_machine_t* am = node->attr_machine;

  // Audit: parity with cli_node_save — an UNSIGNED snapshot's provenance is
  // unauthenticated, and migration re-enrolls authority from it. Require an
  // explicit acknowledgment before acting on it.
  if (node->loaded_unauthenticated) {
    fprintf(stderr,
            "ERROR: refusing to migrate — the loaded state is "
            "unauthenticated (unsigned snapshot); run 'state accept-unverified' "
            "to acknowledge it first\n");
    return CLI_ERR_EXEC;
  }

  if (am->users != NULL) {
    // A v10 file already carries its authority; migration is a no-op there.
    printf("Machine already carries a user registry — nothing to migrate.\n");
    return CLI_OK;
  }
  const char* admin_id = am->base_state.config.bootstrap_admin;
  if (admin_id[0] == '\0') {
    fprintf(stderr, "ERROR: state has no bootstrap_admin to re-enroll\n");
    return CLI_ERR_EXEC;
  }
  if (!am->base_state.node_key_valid) {
    fprintf(stderr,
            "ERROR: state has no live node key to register the admin under\n");
    return CLI_ERR_EXEC;
  }
  // Snapshot v20: the node identity is scheme-generic, but the bootstrap
  // re-enrollment slot below is register_user's fixed 33-byte secp256k1 form
  // — feeding a longer (P-384/PQ) identity into it would truncate the key.
  // Fail closed until scheme-aware user identity (P2 Task 4) widens the
  // registration surface.
  if (!state_node_key_is_scheme(&am->base_state, ECDSA_SECP256K1)) {
    fprintf(stderr,
            "ERROR: migration re-enrollment needs an ECDSA_SECP256K1 node "
            "identity; this state's node key uses a different scheme so the "
            "fixed admin registration slot cannot carry it\n");
    return CLI_ERR_EXEC;
  }

  crabs_error_e err = attribute_machine_register_user(
      am, admin_id, state_node_public_key(&am->base_state, NULL), "");
  if (err != CRABS_SUCCESS) {
    fprintf(stderr, "ERROR: re-enrolling bootstrap admin failed: %s\n",
            cli_error_string(err));
    return CLI_ERR_EXEC;
  }
  user_t* admin = attribute_machine_find_user(am, admin_id);
  if (admin == NULL) {
    fprintf(stderr, "ERROR: re-enrolled bootstrap admin not found\n");
    return CLI_ERR_EXEC;
  }
  strncpy(admin->attributes[0].value, "role:admin", CRABS_MAX_POLICY_EXPR - 1);
  strncpy(admin->attributes[0].verified_by, admin_id, CRABS_MAX_USER_ID - 1);
  admin->attributes[0].verified_at = 0;
  admin->attributes[0].expires_at = 0;
  admin->attribute_count = 1;

  printf("Migrated: bootstrap admin '%s' re-enrolled (key_version=%llu).\n",
         admin_id, (unsigned long long)admin->key_version);
  return CLI_OK;
}

// ============================================================
// User Management
// ============================================================

cli_result_e cli_cmd_user_register(cli_node_t* node, const char* user_id,
                                    const char* public_key_hex) {
  if (node == NULL || !node->initialized) return CLI_ERR_NOT_INIT;
  if (user_id == NULL || public_key_hex == NULL) return CLI_ERR_ARGS;

  uint8_t pk[33];
  cli_result_e rc = cli_hex_to_bytes(public_key_hex, pk, 33);
  if (rc != CLI_OK) {
    printf("Error: Invalid public key hex (expected 66 hex chars).\n");
    return rc;
  }

  crabs_error_e err = attribute_machine_register_user(node->attr_machine, user_id,
                                                        pk, "");
  if (err != CRABS_SUCCESS) {
    printf("Error: %s\n", cli_error_string(err));
    return CLI_ERR_EXEC;
  }

  printf("User '%s' registered.\n", user_id);
  return CLI_OK;
}

cli_result_e cli_cmd_user_list(cli_node_t* node) {
  if (node == NULL || !node->initialized) return CLI_ERR_NOT_INIT;

  user_t* user = node->attr_machine->users;
  if (user == NULL) {
    printf("No users registered.\n");
    return CLI_OK;
  }

  printf("%-20s %-12s %-12s %s\n", "User ID", "Status", "Key Version", "Attributes");
  printf("%-20s %-12s %-12s %s\n", "-------", "------", "------------", "----------");
  while (user != NULL) {
    char pk_hex[67];
    cli_bytes_to_hex(user->public_key, 33, pk_hex);
    printf("%-20s %-12s %-12lu %u attrs (pk: %.8s...)\n",
           user->user_id,
           user->status == USER_ACTIVE ? "active" :
           user->status == USER_SUSPENDED ? "suspended" : "revoked",
           user->key_version,
           user->attribute_count,
           pk_hex);
    user = user->next;
  }
  return CLI_OK;
}

cli_result_e cli_cmd_user_grant(cli_node_t* node, const char* user_id,
                                  const char* role, const char* value) {
  if (node == NULL || !node->initialized) return CLI_ERR_NOT_INIT;
  if (user_id == NULL || role == NULL) return CLI_ERR_ARGS;

  // Audit R5-1: attribute_machine_grant_role validates the attribute NAME
  // charset ([A-Za-z0-9_-]) and constructs the token as "name:value". The
  // CLI historically accepted the full "role:admin" token as the role
  // parameter with an empty value, which produced "role:admin:" (trailing
  // colon) and is now rejected by the name charset check (colon not allowed).
  // Split the role parameter on the first colon: if present, the part before
  // is the name and the part after is the value (the value argument is
  // ignored). If no colon, use role as the name and value as the value.
  char name_buf[CRABS_MAX_POLICY_EXPR];
  const char* name = role;
  const char* val = value ? value : "";
  const char* colon = strchr(role, ':');
  if (colon != NULL) {
    size_t name_len = (size_t)(colon - role);
    if (name_len >= sizeof(name_buf)) name_len = sizeof(name_buf) - 1;
    memcpy(name_buf, role, name_len);
    name_buf[name_len] = '\0';
    name = name_buf;
    val = colon + 1;
  }

  // Audit M-11: the grant rides the signed pipeline — a __grant_role__ op
  // carrying "user_id=<id>;attribute=<name>:<value>", signed by the
  // bootstrap admin (R8-A-2 signer resolution: the users-list head is the
  // newest registration, not necessarily an admin). The executor logs the
  // deciding signer; the handler re-gates through the attribute machine's
  // active-admin check.
  size_t user_id_len = strlen(user_id);
  size_t token_len = strlen(name) + 1 + strlen(val);
  if (user_id_len == 0 || user_id_len >= CRABS_MAX_USER_ID) {
    printf("Error: user id must be 1..%d bytes.\n", CRABS_MAX_USER_ID - 1);
    return CLI_ERR_ARGS;
  }
  if (token_len >= CRABS_MAX_POLICY_EXPR) {
    printf("Error: attribute token exceeds %d bytes.\n",
           CRABS_MAX_POLICY_EXPR - 1);
    return CLI_ERR_ARGS;
  }
  size_t payload_len = strlen("user_id=") + user_id_len +
                       strlen(";attribute=") + token_len;
  char* payload = get_clear_memory(payload_len + 1);
  snprintf(payload, payload_len + 1, "user_id=%s;attribute=%s:%s",
           user_id, name, val);
  crabs_error_e err = _cli_submit_admin_op(node, CRABS_OP_GRANT_ROLE,
                                           (const uint8_t*)payload,
                                           payload_len);
  free(payload);
  if (err != CRABS_SUCCESS) {
    printf("Error: %s\n", cli_error_string(err));
    return CLI_ERR_EXEC;
  }

  printf("Role '%s:%s' granted to '%s'.\n", name, val, user_id);
  return CLI_OK;
}

cli_result_e cli_cmd_user_revoke(cli_node_t* node, const char* user_id,
                                   const char* role) {
  if (node == NULL || !node->initialized) return CLI_ERR_NOT_INIT;
  if (user_id == NULL || role == NULL) return CLI_ERR_ARGS;

  // Audit M-11: the revoke rides the signed pipeline — a __revoke_role__ op
  // carrying "user_id=<id>;attribute=<role>", signed by the bootstrap admin
  // (same signer-resolution rule as grant: users are prepended on
  // registration, so the list head is not necessarily an admin).
  size_t user_id_len = strlen(user_id);
  size_t role_len = strlen(role);
  if (user_id_len == 0 || user_id_len >= CRABS_MAX_USER_ID) {
    printf("Error: user id must be 1..%d bytes.\n", CRABS_MAX_USER_ID - 1);
    return CLI_ERR_ARGS;
  }
  if (role_len == 0 || role_len >= CRABS_MAX_POLICY_EXPR) {
    printf("Error: role must be 1..%d bytes.\n", CRABS_MAX_POLICY_EXPR - 1);
    return CLI_ERR_ARGS;
  }
  size_t payload_len = strlen("user_id=") + user_id_len +
                       strlen(";attribute=") + role_len;
  char* payload = get_clear_memory(payload_len + 1);
  snprintf(payload, payload_len + 1, "user_id=%s;attribute=%s",
           user_id, role);
  crabs_error_e err = _cli_submit_admin_op(node, CRABS_OP_REVOKE_ROLE,
                                           (const uint8_t*)payload,
                                           payload_len);
  free(payload);
  if (err != CRABS_SUCCESS) {
    printf("Error: %s\n", cli_error_string(err));
    return CLI_ERR_EXEC;
  }

  printf("Role '%s' revoked from '%s'.\n", role, user_id);
  return CLI_OK;
}

cli_result_e cli_cmd_user_suspend(cli_node_t* node, const char* user_id) {
  if (node == NULL || !node->initialized) return CLI_ERR_NOT_INIT;
  if (user_id == NULL) return CLI_ERR_ARGS;

  // Audit M-11: the suspension rides the signed pipeline — a
  // __suspend_user__ op carrying "user_id=<id>", signed by the bootstrap
  // admin (same signer-resolution rule as grant/revoke_role: users may be
  // prepended by later registrations, so the list head is not necessarily
  // an admin).
  size_t user_id_len = strlen(user_id);
  if (user_id_len == 0 || user_id_len >= CRABS_MAX_USER_ID) {
    printf("Error: user id must be 1..%d bytes.\n", CRABS_MAX_USER_ID - 1);
    return CLI_ERR_ARGS;
  }
  size_t payload_len = strlen("user_id=") + user_id_len;
  char* payload = get_clear_memory(payload_len + 1);
  snprintf(payload, payload_len + 1, "user_id=%s", user_id);
  crabs_error_e err = _cli_submit_admin_op(node, CRABS_OP_SUSPEND_USER,
                                           (const uint8_t*)payload,
                                           payload_len);
  free(payload);
  if (err != CRABS_SUCCESS) {
    printf("Error: %s\n", cli_error_string(err));
    return CLI_ERR_EXEC;
  }

  printf("User '%s' suspended.\n", user_id);
  return CLI_OK;
}

// ============================================================
// Data Item Management
// ============================================================

static data_type_e _parse_data_type(const char* str) {
  if (strcmp(str, "counter") == 0)      return DATA_TYPE_COUNTER;
  if (strcmp(str, "pn_counter") == 0)   return DATA_TYPE_PN_COUNTER;
  if (strcmp(str, "set") == 0)           return DATA_TYPE_SET;
  if (strcmp(str, "2p_set") == 0)        return DATA_TYPE_2P_SET;
  if (strcmp(str, "register") == 0)      return DATA_TYPE_REGISTER;
  if (strcmp(str, "document") == 0)      return DATA_TYPE_DOCUMENT;
  if (strcmp(str, "resource") == 0)      return DATA_TYPE_RESOURCE;
  if (strcmp(str, "one_shot_set") == 0)  return DATA_TYPE_ONE_SHOT_SET;
  if (strcmp(str, "one_shot_flag") == 0) return DATA_TYPE_ONE_SHOT_FLAG;
  return DATA_TYPE_CUSTOM;
}

static crdt_type_e _parse_crdt_type(const char* str) {
  if (strcmp(str, "g_counter") == 0)    return CRDT_G_COUNTER;
  if (strcmp(str, "pn_counter") == 0)   return CRDT_PN_COUNTER;
  if (strcmp(str, "or_set") == 0)       return CRDT_OR_SET;
  if (strcmp(str, "2p_set") == 0)       return CRDT_2P_SET;
  if (strcmp(str, "lww_reg") == 0)      return CRDT_LWW_REG;
  if (strcmp(str, "rga") == 0)          return CRDT_RGA;
  if (strcmp(str, "one_shot_set") == 0)  return CRDT_ONE_SHOT_SET;
  if (strcmp(str, "one_shot_flag") == 0) return CRDT_ONE_SHOT_FLAG;
  return CRDT_CUSTOM;
}

cli_result_e cli_cmd_item_add(cli_node_t* node, const char* name,
                                const char* type_str) {
  if (node == NULL || !node->initialized) return CLI_ERR_NOT_INIT;
  if (name == NULL || type_str == NULL) return CLI_ERR_ARGS;

  data_type_e dtype = _parse_data_type(type_str);
  // Write-domains follow-up: route creation through the gated
  // data_item_create_with_options. The single <type> word pins the data
  // type; the backing CRDT is the CANONICAL pair for it. The old arm fed
  // the same word to the crdt table too, where every data word except the
  // one-shots fell through to CRDT_CUSTOM — silently minting mismatched
  // pairs (e.g. counter/CRDT_CUSTOM) whose values every crdt-dispatched
  // consumer miscasts (the hole the canonical-pair gate in data_model.c
  // exists to close; mirrored by lineage_blueprint_validate for blueprints).
  if (dtype == DATA_TYPE_CUSTOM) {
    // _parse_data_type's fall-through means "unrecognized word" — the CLI
    // has no vocabulary to author a real custom item, so an unknown word is
    // an argument error with a clear message, not a silent custom mint.
    printf("Error: unknown item type '%s' "
           "(counter|pn_counter|set|2p_set|register|document|resource|"
           "one_shot_set|one_shot_flag).\n", type_str);
    return CLI_ERR_ARGS;
  }
  crdt_type_e crdt = CRDT_CUSTOM;
  if (data_item_canonical_crdt_for_type(dtype, &crdt) != CRABS_SUCCESS) {
    // Unreachable while _parse_data_type and the canonical table stay in
    // lockstep; fail closed anyway — never mint a pair the table rejects.
    printf("Error: %s\n", cli_error_string(CRABS_ERR_TYPE_MISMATCH));
    return CLI_ERR_ARGS;
  }

  data_item_t* item = NULL;
  crabs_error_e create_err =
      data_item_create_with_options(name, dtype, crdt, NULL, &item);
  if (create_err != CRABS_SUCCESS) {
    printf("Error: %s\n", cli_error_string(create_err));
    return create_err == CRABS_ERR_TYPE_MISMATCH ? CLI_ERR_ARGS : CLI_ERR_EXEC;
  }

  // Audit M-11: planting goes through a SIGNED __add_item__ op whose payload
  // is the canonical per-item wire form — the durable log attributes the
  // creation to the bootstrap admin and the executor's handler applies the
  // wire-carried-item validation gate before state_add_item. The local item
  // is only the serialization source; the handler plants its own copy.
  serialized_buffer_t* wire = crabs_serialize_data_item(item);
  data_item_destroy(item);
  if (wire == NULL) {
    printf("Error: %s\n", cli_error_string(CRABS_ERR_SERIALIZATION_ERROR));
    return CLI_ERR_EXEC;
  }
  crabs_error_e err =
      _cli_submit_admin_op(node, CRABS_OP_ADD_ITEM, wire->data, wire->len);
  serialized_buffer_destroy(wire);
  if (err != CRABS_SUCCESS) {
    printf("Error: %s\n", cli_error_string(err));
    return CLI_ERR_EXEC;
  }

  printf("Data item '%s' added (type=0x%02x, crdt=0x%02x).\n", name, dtype, crdt);
  return CLI_OK;
}

cli_result_e cli_cmd_item_list(cli_node_t* node) {
  return cli_cmd_state_items(node);
}

// Write-domains v1 surface: per-item domain inspection. Prints the domain
// pill word, the declared writer (SOVEREIGN), the chain sequence head, the
// ordering module id (GROUP_ORDERED), and the quarantined-writer list the
// item has accumulated from equivocation reports.
cli_result_e cli_cmd_item_info(cli_node_t* node, const char* name) {
  if (node == NULL || !node->initialized) return CLI_ERR_NOT_INIT;
  if (name == NULL) return CLI_ERR_ARGS;

  data_item_t* item = state_find_item(&node->attr_machine->base_state, name);
  if (item == NULL) {
    printf("Error: no data item named '%s'.\n", name);
    return CLI_ERR_EXEC;
  }

  printf("Data item '%s'\n", item->name);
  printf("  domain:          %s\n", _write_domain_word(item->write_domain));
  printf("  writer:          %s\n",
         item->writer[0] != '\0' ? item->writer : "(none)");
  printf("  item_seq:        %llu\n", (unsigned long long)item->item_seq);
  printf("  ordering_module: %u\n", (unsigned)item->ordering_module);
  // GROUP_ORDERED rows also report the ordering module's live status from
  // the state's module pointer — the two-phase pipeline only runs while a
  // module is attached.
  if (item->write_domain == CRABS_DOMAIN_GROUP_ORDERED) {
    crabs_raft_module_t* module =
        (crabs_raft_module_t*)state_raft_module(&node->attr_machine->base_state);
    if (module == NULL) {
      printf("  module:          detached (group writes fail closed)\n");
    } else {
      printf("  module:          attached — %s, commit tip %llu\n",
             crabs_raft_module_is_leader(module) ? "leader"
                                                 : "follower",
             (unsigned long long)crabs_raft_module_committed_tip(module));
    }
  }
  printf("  forks:           %u\n", item->fork_count);
  for (uint32_t fork_index = 0; fork_index < item->fork_count; fork_index++) {
    printf("    quarantined:   %s\n", item->fork_writers[fork_index]);
  }
  return CLI_OK;
}

// ============================================================
// Raft ordering module diagnostics
// ============================================================
// Minimal operational surfaces (Phase 4): attach a module to this node's
// state and read its point diagnostics. Replication/timers belong to the
// app embedding the CLI, not to the shell — the diagnostics exist so an
// operator can answer "is the group path live here?".

cli_result_e cli_cmd_raft_attach(cli_node_t* node, int argc, char** argv) {
  if (node == NULL || !node->initialized) return CLI_ERR_NOT_INIT;
  // argv: [0]=crabs [1]=raft [2]=attach [3]=<node_id> [4..]=peers beyond self.
  if (argc < 4) {
    printf("Usage: raft attach <node_id> [peer_id ...]\n");
    printf("  node_id is the FIRST member; add one argument per further peer\n");
    printf("  (all members listed, self included — 1 id means the degenerate\n");
    printf("  single-node cluster). Timers use the documented defaults.\n");
    return CLI_ERR_ARGS;
  }
  const char* self_id = argv[3];
  if (strlen(self_id) >= CRABS_MAX_USER_ID) {
    printf("Error: node id exceeds %d bytes.\n", CRABS_MAX_USER_ID - 1);
    return CLI_ERR_ARGS;
  }
  uint32_t peer_count = (uint32_t)(argc - 3);
  if (peer_count > CRABS_RAFT_MAX_PEERS) {
    printf("Error: at most %d members.\n", CRABS_RAFT_MAX_PEERS);
    return CLI_ERR_ARGS;
  }
  const char** peer_ids = (const char**)malloc(peer_count * sizeof(char*));
  if (peer_ids == NULL) return CLI_ERR_EXEC;
  for (uint32_t peer_index = 0; peer_index < peer_count; peer_index++) {
    peer_ids[peer_index] = argv[3 + peer_index];
  }
  if (state_raft_module(&node->attr_machine->base_state) != NULL) {
    free(peer_ids);
    printf("Error: a raft module is already attached to this node.\n");
    return CLI_ERR_EXEC;
  }
  crabs_raft_config_t config;
  crabs_raft_config_defaults(&config);
  strncpy(config.node_id, self_id, CRABS_MAX_USER_ID - 1);
  config.node_id[CRABS_MAX_USER_ID - 1] = '\0';
  config.peer_count = peer_count;
  for (uint32_t peer_index = 0; peer_index < peer_count; peer_index++) {
    strncpy(config.peer_ids[peer_index], peer_ids[peer_index],
            CRABS_MAX_USER_ID - 1);
    config.peer_ids[peer_index][CRABS_MAX_USER_ID - 1] = '\0';
  }
  crabs_raft_module_t* module = crabs_raft_module_create(&config);
  if (module == NULL) {
    free(peer_ids);
    printf("Error: raft module create refused the configuration (the node\n"
           "       id must be among the listed peers).\n");
    return CLI_ERR_EXEC;
  }
  crabs_error_e rc = state_attach_raft_module(&node->attr_machine->base_state,
                                              module);
  if (rc != CRABS_SUCCESS) {
    crabs_raft_module_destroy(module);
    free(peer_ids);
    printf("Error: %s\n", cli_error_string(rc));
    return CLI_ERR_EXEC;
  }
  free(peer_ids);
  printf("Raft module attached: node '%s', %u member(s), module_id %u.\n",
         self_id, (unsigned)peer_count, (unsigned)config.module_id);
  printf("Note: the CLI does not run the raft host loop — replication needs a\n"
           "transport/tick host around this state (see the ordering docs).\n");
  return CLI_OK;
}

cli_result_e cli_cmd_raft_status(cli_node_t* node) {
  if (node == NULL || !node->initialized) return CLI_ERR_NOT_INIT;
  state_t* state = &node->attr_machine->base_state;
  crabs_raft_module_t* module = (crabs_raft_module_t*)state_raft_module(state);
  if (module == NULL) {
    printf("Raft ordering module: NOT attached (group-item writes fail\n"
           "closed with ordering_path).\n");
    return CLI_OK;
  }
  printf("Raft ordering module:\n");
  printf("  term:            %llu\n",
         (unsigned long long)crabs_raft_module_current_term(module));
  printf("  leader:          %s\n",
         crabs_raft_module_is_leader(module) ? "this node"
                                             : "another node / undecided");
  printf("  commit tip:      %llu\n",
         (unsigned long long)crabs_raft_module_committed_tip(module));
  printf("  log entries:     %llu\n",
         (unsigned long long)crabs_raft_module_log_length(module));
  printf("  config change:   %s\n",
         crabs_raft_module_config_change_pending(module) ? "in flight"
                                                         : "idle");
  char member_ids[CRABS_RAFT_MAX_PEERS][CRABS_MAX_USER_ID];
  uint32_t member_count = crabs_raft_module_committed_members(module, member_ids);
  printf("  members (%u):     ", (unsigned)member_count);
  for (uint32_t member_index = 0; member_index < member_count; member_index++) {
    printf("%s%s", member_index > 0 ? ", " : "", member_ids[member_index]);
  }
  printf("\n");
  uint32_t pending_count = 0;
  for (const raft_pending_proposal_t* pending =
           (const raft_pending_proposal_t*)state->raft_pending_proposals;
       pending != NULL; pending = pending->next) {
    pending_count++;
  }
  printf("  pending submits: %u\n", (unsigned)pending_count);
  printf("  retry shelf:     %s (%u attempt%s)\n",
         state_raft_shelf_active(state) ? "blocked" : "clear",
         (unsigned)state_raft_shelf_attempt_count(state),
         state_raft_shelf_attempt_count(state) == 1 ? "" : "s");
  printf("  rejected msg:    %u\n",
         (unsigned)crabs_raft_module_rejected_message_count(module));
  return CLI_OK;
}

// ============================================================
// Policy Management
// ============================================================

cli_result_e cli_cmd_policy_add(cli_node_t* node, const char* operation,
                                  const char* expression) {
  if (node == NULL || !node->initialized) return CLI_ERR_NOT_INIT;
  if (operation == NULL || expression == NULL) return CLI_ERR_ARGS;

  // Audit M-11: a policy declaration is an administrative mutation and must
  // ride the signed pipeline — a signed __add_policy__ op whose payload is
  // "operation=<name>;expression=<expr>" (the expression is the payload
  // remainder verbatim, so spaces survive). Length-gate here so the handler
  // never sees a truncated field (a shortened expression is a weakened
  // policy).
  size_t operation_len = strlen(operation);
  size_t expression_len = strlen(expression);
  if (operation_len == 0 || operation_len >= CRABS_MAX_OP_NAME) {
    printf("Error: operation name must be 1..%d bytes.\n", CRABS_MAX_OP_NAME - 1);
    return CLI_ERR_ARGS;
  }
  if (expression_len >= CRABS_MAX_POLICY_EXPR) {
    printf("Error: expression exceeds %d bytes.\n", CRABS_MAX_POLICY_EXPR - 1);
    return CLI_ERR_ARGS;
  }
  if (strchr(operation, ';') != NULL || strchr(operation, '=') != NULL) {
    // The payload is "operation=<name>;expression=..." — a ';' or '=' in the
    // name would corrupt the field boundary.
    printf("Error: operation name may not contain ';' or '='.\n");
    return CLI_ERR_ARGS;
  }

  size_t payload_len = strlen("operation=") + operation_len +
                       strlen(";expression=") + expression_len;
  char* payload = get_clear_memory(payload_len + 1);
  snprintf(payload, payload_len + 1, "operation=%s;expression=%s",
           operation, expression);
  crabs_error_e err = _cli_submit_admin_op(node, CRABS_OP_ADD_POLICY,
                                           (const uint8_t*)payload,
                                           payload_len);
  free(payload);
  if (err != CRABS_SUCCESS) {
    printf("Error: %s\n", cli_error_string(err));
    return CLI_ERR_EXEC;
  }

  printf("Policy added: %s -> %s\n", operation, expression);
  return CLI_OK;
}

// ============================================================
// Key Management
// ============================================================

cli_result_e cli_cmd_key_generate(void) {
  ecdsa_keypair_t* keypair = crypto_ecdsa_generate();
  if (keypair == NULL) {
    printf("Error: Failed to generate ECDSA keypair.\n");
    return CLI_ERR_EXEC;
  }

  char priv_hex[65];
  char pub_hex[67];
  cli_bytes_to_hex(keypair->private_key, 32, priv_hex);
  cli_bytes_to_hex(keypair->public_key, 33, pub_hex);

  printf("ECDSA Keypair Generated:\n");
  printf("  Private Key: %s\n", priv_hex);
  printf("  Public Key:  %s\n", pub_hex);

  crypto_ecdsa_keypair_destroy(keypair);
  // A10-L4: custody hygiene — the printed private-key hex must not linger
  // in a live stack buffer after the operator has custody of it.
  OPENSSL_cleanse(priv_hex, sizeof(priv_hex));
  return CLI_OK;
}

cli_result_e cli_cmd_key_refresh(cli_node_t* node, const char* user_id) {
  if (node == NULL || !node->initialized) return CLI_ERR_NOT_INIT;
  if (user_id == NULL) return CLI_ERR_ARGS;

  // Create and submit a refresh key operation
  operation_t* op = operation_create(CRABS_OP_REFRESH_KEY);
  if (op == NULL) return CLI_ERR_EXEC;

  strncpy(op->signer_id, user_id, CRABS_MAX_USER_ID - 1);

  refresh_key_response_t response;
  crabs_error_e err = state_machine_op_refresh_key(&node->attr_machine->base_state, op, &response);
  operation_destroy(op);

  if (err != CRABS_SUCCESS) {
    printf("Error: Key refresh failed: %s\n", cli_error_string(err));
    return CLI_ERR_EXEC;
  }

  printf("Key refreshed for user '%s'.\n", user_id);
  printf("  Envelope length: %u bytes\n", response.envelope_data_len);

  user_t* user = attribute_machine_find_user(node->attr_machine, user_id);
  if (user != NULL) {
    printf("  New key version: %llu\n", (unsigned long long)user->key_version);
  }

  return CLI_OK;
}

cli_result_e cli_cmd_key_revoke(cli_node_t* node, const char* user_id,
                                  const char* new_public_key_hex) {
  if (node == NULL || !node->initialized) return CLI_ERR_NOT_INIT;
  if (user_id == NULL || new_public_key_hex == NULL) return CLI_ERR_ARGS;

  uint8_t new_pk[33];
  if (cli_hex_to_bytes(new_public_key_hex, new_pk, 33) != CLI_OK) {
    printf("Error: new public key must be 66 hex chars.\n");
    return CLI_ERR_ARGS;
  }

  // Audit H-B: node-blind rotation. The node records the user's new public
  // key and issues an envelope; it never generates or holds the private key.
  // Audit M-12: the rotation envelope must carry the node's LIVE clock —
  // issued_at 0 told the ABE keygen to mint for the base attribute set,
  // silently dropping the user's unexpired TEMPORARY attributes from the
  // rotated key.
  uint64_t rotate_now_ms = 0;
  if (!state_get_time_ms(&node->attr_machine->base_state, &rotate_now_ms)) {
    rotate_now_ms = 0;
  }
  recovery_result_t* result = crypto_revoke_and_rotate(
      (const abe_master_key_t*)node->attr_machine->base_state.abe_mk,
      node->node_key->private_key,
      node->attr_machine,
      user_id,
      new_pk,
      node->attr_machine->base_state.version,
      rotate_now_ms);

  if (result == NULL) {
    printf("Error: Key revocation failed.\n");
    return CLI_ERR_EXEC;
  }

  printf("Keys revoked and rotated for user '%s'.\n", user_id);
  char pub_hex[67];
  cli_bytes_to_hex(result->new_public_key, 33, pub_hex);
  printf("  New public key recorded: %s\n", pub_hex);
  printf("  (Private key is held by the user; the node does not know it.)\n");

  crypto_recovery_result_destroy(result);
  return CLI_OK;
}

// ============================================================
// Operation Submission
// ============================================================

// R7-11 watermark stamp: the next strictly-increasing Lamport time for the
// signer = their maximum logged Lamport time + 1. Without this an op left at
// lamport 0 is refused as a replay after the signer's very first op (every
// logged entry is then NOT strictly older than the next). Callers that set
// op->lamport_time themselves are never overwritten.
static uint64_t _op_next_lamport_time(state_t* state, const char* signer_id) {
  uint64_t watermark = 0;
  for (uint64_t entry_index = state->log_count; entry_index > 0;
       entry_index--) {
    const log_entry_t* entry = &state->log[entry_index - 1];
    if (strcmp(entry->signer_id, signer_id) != 0) continue;
    if (entry->ordering_system == CRABS_ORDERING_LAMPORT &&
        entry->lamport_time > watermark) {
      watermark = entry->lamport_time;
    }
  }
  return watermark + 1;
}

// Shared op-submission tail: sign the prepared op with the signer's own
// custodied key (audit M-17: the CLI signs under op->signer_id, never the
// node key for everyone) and execute it on the machine. The caller fills in
// type, uuid, payload and signer_id first; on failure the caller destroys
// the op and surfaces cli_error_string(err).
static crabs_error_e _op_sign_and_execute(cli_node_t* node, operation_t* op) {
  if (node == NULL || !node->initialized || op == NULL) {
    return CRABS_ERR_INVALID_PARAM;
  }

  // If the CLI holds no key for the signer, the op is left unsigned and
  // execution will reject it (fail-closed).
  if (op->signer_id[0] != '\0' && node->attr_machine->base_state.node_key_valid) {
    if (op->lamport_time == 0) {
      op->lamport_time = _op_next_lamport_time(&node->attr_machine->base_state,
                                               op->signer_id);
    }
    user_t* user = attribute_machine_find_user(node->attr_machine, op->signer_id);
    if (user != NULL) {
      // P2 Task 5: custody resolves in either shape — the legacy fixed
      // keypair (secp256k1) or the scheme-tagged heap secret (p384/mldsa65).
      signature_scheme_e custody_scheme = SCHEME_UNSPECIFIED;
      const uint8_t* custody_secret = NULL;
      uint32_t custody_secret_len = 0;
      if (_cli_custody_resolve(node, op->signer_id, &custody_scheme,
                               &custody_secret, &custody_secret_len)) {
        // Both the signer version AND the scheme tag are part of the signed
        // canonical form — set them BEFORE serializing. The secp256k1 custody
        // keeps SCHEME_UNSPECIFIED (the pre-v7 legacy shape the fixed-slot
        // verify path resolves); a scheme-tagged custody stamps its own
        // scheme so verification re-serializes bitwise-identical bytes.
        if (custody_scheme != ECDSA_SECP256K1) {
          op->sig_scheme = custody_scheme;
        }
        op->signer_key_version = user->key_version;
        serialized_buffer_t* sig_data = crabs_serialize_for_signing(op);
        if (sig_data != NULL) {
          if (custody_scheme == ECDSA_SECP256K1) {
            // Legacy path: sign into a stack buffer, store on the op's heap
            // signature block (op-wire v7), NO scheme tag — the resulting
            // 64-byte signature and unsigned op->sig_scheme keep the
            // pre-v7 verification shape the fixed-slot users expect. The
            // dispatcher resolves to the same primitive this call makes
            // (same 64-byte r||s shape, cross-verifiable — a signature from
            // either path verifies under the legacy verifier; pinned by
            // DispatchEcdsaMatchesLegacyEcdsaSign), so the explicit legacy
            // call is only kept for that shape guarantee at zero cost.
            // Bit-equality of signatures is NOT expected: ECDSA nonces are
            // randomized, so two signing calls never produce equal bytes.
            uint8_t signature[CRABS_SIG_SIZE];
            crabs_error_e sign_err = crypto_ecdsa_sign(custody_secret,
                                                       sig_data->data, sig_data->len,
                                                       signature);
            if (sign_err == CRABS_SUCCESS) {
              sign_err = operation_signature_set(op, signature, CRABS_SIG_SIZE);
            }
            OPENSSL_cleanse(signature, CRABS_SIG_SIZE);
            if (sign_err != CRABS_SUCCESS) {
              // A failed sign must not leave a stamped scheme behind unsigned
              // (same reset as the scheme-tagged path and the serialize
              // failure below — the stamp-implies-signature invariant).
              op->sig_scheme = SCHEME_UNSPECIFIED;
              op->signer_key_version = 0;
            }
          } else {
            // Scheme-tagged path: sign through the dispatch layer with the
            // custody's registry-exact secret. Verification resolves the
            // signer through the scheme-aware keyring path (a non-secp admin
            // has no fixed slot).
            uint8_t signature[CRABS_MAX_SIG_SIZE];
            uint32_t signature_len = 0;
            crabs_error_e sign_err = crypto_dispatch_sign(
                custody_scheme,
                custody_secret, custody_secret_len,
                sig_data->data, sig_data->len,
                signature, sizeof(signature), &signature_len);
            if (sign_err == CRABS_SUCCESS &&
                signature_len != crypto_dispatch_signature_size(custody_scheme)) {
              sign_err = CRABS_ERR_CRYPTOGRAPHIC_ERROR;
            }
            if (sign_err == CRABS_SUCCESS) {
              sign_err = operation_signature_set(op, signature, signature_len);
            }
            if (sign_err != CRABS_SUCCESS) {
              // A failed sign must not leave a stamped scheme behind unsigned
              // (both stamped fields reset, symmetric with the serialize
              // failure below — the stamp-implies-signature invariant).
              op->sig_scheme = SCHEME_UNSPECIFIED;
              op->signer_key_version = 0;
            }
            OPENSSL_cleanse(signature, sizeof(signature));
          }
          serialized_buffer_destroy(sig_data);
        } else {
          // The stamp cannot be deferred (both fields are inside the signed
          // bytes), so a serialization failure after stamping must reset the
          // same way a failed sign does — a stamp on an unsigned op would
          // break the stamp-implies-signature invariant.
          op->sig_scheme = SCHEME_UNSPECIFIED;
          op->signer_key_version = 0;
        }
      }
    }
  }

  return state_machine_execute(&node->attr_machine->base_state, op);
}

// Audit M-10/M-11: shared builder for the CLI's signed administrative ops.
// Every state-mutating CLI command runs a SIGNED op of the given type
// through the executor — the durable log then carries WHO decided the
// mutation (bootstrap admin signer + op uuid) instead of an unattributable
// direct write. The payload is copied verbatim (NULL for payload-less ops).
// On failure the caller surfaces cli_error_string(err); the op is always
// destroyed here.
static crabs_error_e _cli_submit_admin_op(cli_node_t* node, const char* type,
                                          const uint8_t* payload,
                                          size_t payload_len) {
  if (node == NULL || !node->initialized || type == NULL) {
    return CRABS_ERR_INVALID_PARAM;
  }
  operation_t* op = operation_create(type);
  if (op == NULL) return CRABS_ERR_OOM;

  // A CSPRNG failure must not hand the dedup layer a zero/partial uuid
  // (replay-collision hazard) — refuse the submission outright.
  if (crypto_random_bytes(op->uuid, CRABS_UUID_SIZE) != CRABS_SUCCESS) {
    operation_destroy(op);
    return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  }
  // The administrative signer is the bootstrap admin: users are prepended
  // on registration, so the users-list head is NOT necessarily an admin
  // (R8-A-2's signer-resolution rule).
  strncpy(op->signer_id, node->attr_machine->base_state.config.bootstrap_admin,
          CRABS_MAX_USER_ID - 1);
  if (payload != NULL && payload_len > 0) {
    if (payload_len > UINT32_MAX) {
      operation_destroy(op);
      return CRABS_ERR_INVALID_PARAM;
    }
    op->payload = get_clear_memory(payload_len);
    memcpy(op->payload, payload, payload_len);
    op->payload_size = (uint32_t)payload_len;
  }

  crabs_error_e err = _op_sign_and_execute(node, op);
  operation_destroy(op);
  return err;
}

cli_result_e cli_cmd_op_submit(cli_node_t* node, const char* type,
                                 const char* payload_hex, const char* signer_id) {
  if (node == NULL || !node->initialized) return CLI_ERR_NOT_INIT;
  if (type == NULL) return CLI_ERR_ARGS;

  operation_t* op = operation_create(type);
  if (op == NULL) {
    printf("Error: Failed to create operation.\n");
    return CLI_ERR_EXEC;
  }

  // Set signer
  if (signer_id != NULL) {
    strncpy(op->signer_id, signer_id, CRABS_MAX_USER_ID - 1);
  }

  // Generate UUID for the operation. A RNG failure here must not hand the
  // dedup layer a zero/partial uuid (replay-collision hazard), so the submit
  // is refused outright.
  if (crypto_random_bytes(op->uuid, CRABS_UUID_SIZE) != CRABS_SUCCESS) {
    operation_destroy(op);
    printf("Error: CSPRNG failure while assigning operation uuid.\n");
    return CLI_ERR_EXEC;
  }

  // Set resources for lock/unlock/verify/rollback/force_unlock/extend operations
  // by finding all RESOURCE-type data items
  if (operation_is_builtin(type)) {
    data_item_t* item = node->attr_machine->base_state.items;
    uint32_t res_count = 0;
    // Count resource items for lock operations
    while (item != NULL) {
      if (item->type == DATA_TYPE_RESOURCE) res_count++;
      item = item->next;
    }
    if (res_count > 0) {
      op->resource_count = res_count;
      op->resources = get_clear_memory(res_count * CRABS_MAX_USER_ID);
      op->required_state = get_clear_memory(res_count * sizeof(protocol_state_e));
      op->next_state = get_clear_memory(res_count * sizeof(protocol_state_e));
      item = node->attr_machine->base_state.items;
      uint32_t idx = 0;
      while (item != NULL && idx < res_count) {
        if (item->type == DATA_TYPE_RESOURCE) {
          strncpy(op->resources[idx], item->name, CRABS_MAX_USER_ID - 1);
          // Set required state based on the operation type
          if (strcmp(type, CRABS_OP_LOCK) == 0) {
            op->required_state[idx] = PROTOCOL_IDLE;
          } else if (strcmp(type, CRABS_OP_UNLOCK) == 0) {
            op->required_state[idx] = PROTOCOL_VERIFIED;
          } else if (strcmp(type, CRABS_OP_VERIFY) == 0) {
            op->required_state[idx] = PROTOCOL_MODIFIED;
          } else if (strcmp(type, CRABS_OP_ROLLBACK) == 0) {
            op->required_state[idx] = PROTOCOL_MODIFIED;
          } else if (strcmp(type, CRABS_OP_EXTEND) == 0) {
            op->required_state[idx] = PROTOCOL_LOCKED;
          } else if (strcmp(type, CRABS_OP_FORCE_UNLOCK) == 0) {
            op->required_state[idx] = PROTOCOL_LOCKED;
          }
          idx++;
        }
        item = item->next;
      }
    }
  }

  // Set payload if provided
  if (payload_hex != NULL) {
    size_t hex_len = strlen(payload_hex);
    size_t payload_len = hex_len / 2;
    if (payload_len > 0) {
      op->payload = get_clear_memory(payload_len);
      cli_result_e rc = cli_hex_to_bytes(payload_hex, op->payload, payload_len);
      if (rc != CLI_OK) {
        operation_destroy(op);
        printf("Error: Invalid payload hex.\n");
        return rc;
      }
      op->payload_size = (uint32_t)payload_len;
    }
  }

  // Sign the operation with the signer's own custodied key (audit M-17)
  // and execute it.
  crabs_error_e err = _op_sign_and_execute(node, op);
  if (err != CRABS_SUCCESS) {
    operation_destroy(op);
    printf("Error: Operation '%s' failed: %s\n", type, cli_error_string(err));
    return CLI_ERR_EXEC;
  }

  printf("Operation '%s' submitted successfully.\n", type);
  operation_destroy(op);
  return CLI_OK;
}

// ============================================================
// Dedup Commands
// ============================================================

static dedup_type_e _parse_dedup_type(const char* str, bool* valid) {
  if (strcmp(str, "none") == 0)      { *valid = true; return DEDUP_NONE; }
  if (strcmp(str, "per_user") == 0)  { *valid = true; return DEDUP_PER_USER; }
  if (strcmp(str, "global") == 0)    { *valid = true; return DEDUP_GLOBAL; }
  if (strcmp(str, "custom") == 0)    { *valid = true; return DEDUP_CUSTOM; }
  *valid = false;
  return DEDUP_NONE;
}

cli_result_e cli_cmd_op_define(cli_node_t* node, const char* op_type_name,
                                const char* dedup_type_str,
                                const char* tracker_path,
                                const char* flag_path,
                                const char* condition) {
  if (node == NULL || !node->initialized) return CLI_ERR_NOT_INIT;
  if (op_type_name == NULL || dedup_type_str == NULL) return CLI_ERR_ARGS;

  bool dedup_valid = false;
  dedup_type_e dtype = _parse_dedup_type(dedup_type_str, &dedup_valid);
  if (!dedup_valid) {
    printf("Error: Invalid dedup type '%s'. Use none|per_user|global|custom.\n", dedup_type_str);
    return CLI_ERR_ARGS;
  }

  operation_t* op = operation_create(CRABS_OP_DEFINE_OPERATION);
  if (op == NULL) return CLI_ERR_EXEC;

  op->resource_count = 1;
  op->resources = get_clear_memory(CRABS_MAX_USER_ID);
  strncpy(op->resources[0], op_type_name, CRABS_MAX_USER_ID - 1);
  // The signing serializer iterates resource_count indexed required_state /
  // next_state slots, so both arrays must exist for a resourced op even
  // though __define_operation_type__ is exempt from the transition gate
  // (its resources[0] names the op TYPE, not an item). Zeroed = IDLE.
  op->required_state = get_clear_memory(sizeof(protocol_state_e));
  op->next_state = get_clear_memory(sizeof(protocol_state_e));
  // Use the bootstrap admin as the signer (config.bootstrap_admin): users
  // are prepended on registration, so users->user_id is the newest
  // registered user. The op runs the full signed pipeline (audit M-11) —
  // only a signer satisfying the __define_operation_type__ policy (default
  // role:admin) passes its authorization check.
  strncpy(op->signer_id, node->attr_machine->base_state.config.bootstrap_admin,
          CRABS_MAX_USER_ID - 1);

  // A CSPRNG failure must not hand the dedup layer a zero/partial uuid
  // (replay-collision hazard) — refuse the submission outright.
  if (crypto_random_bytes(op->uuid, CRABS_UUID_SIZE) != CRABS_SUCCESS) {
    operation_destroy(op);
    printf("Error: CSPRNG failure while assigning operation uuid.\n");
    return CLI_ERR_EXEC;
  }

  op->dedup.type = dtype;
  if (dtype == DEDUP_PER_USER) {
    if (tracker_path == NULL) {
      operation_destroy(op);
      printf("Error: PER_USER dedup requires a tracker_path.\n");
      return CLI_ERR_ARGS;
    }
    strncpy(op->dedup.tracker_path, tracker_path, CRABS_MAX_DEDUP_PATH - 1);
  } else if (dtype == DEDUP_GLOBAL) {
    if (flag_path == NULL) {
      operation_destroy(op);
      printf("Error: GLOBAL dedup requires a flag_path.\n");
      return CLI_ERR_ARGS;
    }
    strncpy(op->dedup.flag_path, flag_path, CRABS_MAX_DEDUP_PATH - 1);
  } else if (dtype == DEDUP_CUSTOM) {
    if (condition == NULL) {
      operation_destroy(op);
      printf("Error: CUSTOM dedup requires a condition expression.\n");
      return CLI_ERR_ARGS;
    }
    strncpy(op->dedup.condition, condition, CRABS_MAX_POLICY_EXPR - 1);
  }

  // Sign with the bootstrap admin's custodied key and execute through the
  // machine (audit M-11: define-op-type was the last pipeline-bypassing
  // direct handler call; the durable log must carry the defining signer).
  // The executor's step-6 carried-spec refusal exempts
  // __define_operation_type__ — the dedup struct IS the signed registration
  // payload, never applied as a guard for the define op itself.
  crabs_error_e err = _op_sign_and_execute(node, op);
  operation_destroy(op);

  if (err != CRABS_SUCCESS) {
    printf("Error: Define operation '%s' failed: %s\n", op_type_name, cli_error_string(err));
    return CLI_ERR_EXEC;
  }

  printf("Operation type '%s' defined with dedup=%s.\n", op_type_name, dedup_type_str);
  return CLI_OK;
}

cli_result_e cli_cmd_op_check_dedup(cli_node_t* node, const char* op_type_name,
                                      const char* signer_id) {
  if (node == NULL || !node->initialized) return CLI_ERR_NOT_INIT;
  if (op_type_name == NULL) return CLI_ERR_ARGS;

  operation_t* op = operation_create(op_type_name);
  if (op == NULL) return CLI_ERR_EXEC;

  if (signer_id) {
    strncpy(op->signer_id, signer_id, CRABS_MAX_USER_ID - 1);
  }

  crabs_error_e err = state_machine_op_check_dedup(&node->attr_machine->base_state, op);
  operation_destroy(op);

  if (err == CRABS_SUCCESS) {
    printf("Dedup check passed for '%s'.\n", op_type_name);
    return CLI_OK;
  } else if (err == CRABS_ERR_ALREADY_PERFORMED) {
    printf("Dedup check rejected for '%s': already performed.\n", op_type_name);
    return CLI_ERR_EXEC;
  } else if (err == CRABS_ERR_ALREADY_EXECUTED) {
    printf("Dedup check rejected for '%s': already executed.\n", op_type_name);
    return CLI_ERR_EXEC;
  } else if (err == CRABS_ERR_CONDITION_NOT_MET) {
    printf("Dedup check rejected for '%s': condition not met.\n", op_type_name);
    return CLI_ERR_EXEC;
  } else {
    printf("Dedup check error for '%s': %s\n", op_type_name, cli_error_string(err));
    return CLI_ERR_EXEC;
  }
}

// ============================================================
// Compaction Command (v1.5.2 §4.3)
// ============================================================

cli_result_e cli_cmd_compact(cli_node_t* node) {
  if (node == NULL || !node->initialized) return CLI_ERR_NOT_INIT;

  // Audit M-10: compaction is an administrative decision and must be
  // attributable — submit a SIGNED __compact__ op through the executor so
  // the durable log carries the deciding signer and op uuid. The handler
  // (state_machine_op_compact) runs the state's persistent engine when one
  // is wired (preserving the OT-path local_vc), else a fresh single-replica
  // engine whose counters die with it — so the per-run stats below are only
  // reportable from a wired engine (read as deltas around the op).
  state_t* state = &node->attr_machine->base_state;
  crabs_compaction_engine_t* wired_engine =
      (crabs_compaction_engine_t*)state->compaction_engine;
  uint64_t compacted_before = 0;
  uint64_t skipped_before = 0;
  uint64_t unsafe_before = 0;
  if (wired_engine != NULL) {
    compacted_before = crabs_engine_compaction_count(wired_engine);
    skipped_before = crabs_engine_skipped_count(wired_engine);
    unsafe_before = crabs_engine_unsafe_count(wired_engine);
  }

  crabs_error_e err = _cli_submit_admin_op(node, CRABS_OP_COMPACT, NULL, 0);
  if (err != CRABS_SUCCESS) {
    printf("Compaction error: %s\n", cli_error_string(err));
    return CLI_ERR_EXEC;
  }

  if (wired_engine != NULL) {
    printf("Compaction completed. Items compacted: %llu, Skipped: %llu, Unsafe: %llu\n",
           (unsigned long long)(crabs_engine_compaction_count(wired_engine) -
                                compacted_before),
           (unsigned long long)(crabs_engine_skipped_count(wired_engine) -
                                skipped_before),
           (unsigned long long)(crabs_engine_unsafe_count(wired_engine) -
                                unsafe_before));
  } else {
    printf("Compaction completed (signed __compact__ op logged; no persistent "
           "compaction engine is wired, so per-run item counters are not "
           "retained).\n");
  }
  return CLI_OK;
}

// ============================================================
// Time Source Selection (A10-L9 wiring)
// ============================================================

cli_result_e cli_cmd_time_source_https(cli_node_t* node, const char* url) {
  if (node == NULL || !node->initialized) return CLI_ERR_NOT_INIT;

  if (url != NULL) {
    // The native transport's URL parser enforces the scheme downstream too;
    // rejecting here just yields a clearer message. A bad url must change
    // NOTHING on the node (no mode flip, no ops churn).
    if (strncmp(url, "https://", 8) != 0 || url[8] == '\0' ||
        url[8] == '/' || url[8] == ':') {
      fprintf(stderr, "ERROR: time source URL must be https://<host>[/path] "
                      "(got '%s')\n", url);
      return CLI_ERR_ARGS;
    }
    if (strlen(url) > sizeof(node->https_url) - 1) {
      fprintf(stderr, "ERROR: time source URL too long (max %u chars)\n",
              (unsigned)(sizeof(node->https_url) - 1));
      return CLI_ERR_ARGS;
    }
  }

  node->time_source_mode = CLI_TIME_SOURCE_HTTPS;
  node->https_url[0] = '\0';
  if (url != NULL) {
    memcpy(node->https_url, url, strlen(url) + 1);
  }
  _cli_apply_time_source(node);
  if (node->https_source == NULL) {
    // Creation failed — leave the machine on NO source rather than silently
    // on the system clock (fail closed, R7-02), but don't record a selection
    // we could not honor.
    node->time_source_mode = CLI_TIME_SOURCE_SYSTEM;
    node->https_url[0] = '\0';
    return CLI_ERR_EXEC;
  }
  printf("Time source: https: %s\n",
         node->https_url[0] != '\0' ? node->https_url
                                    : CRABS_TIME_SOURCE_DEFAULT_URL);
  return CLI_OK;
}

cli_result_e cli_cmd_time_source_system(cli_node_t* node) {
  if (node == NULL || !node->initialized) return CLI_ERR_NOT_INIT;
  node->time_source_mode = CLI_TIME_SOURCE_SYSTEM;
  node->https_url[0] = '\0';
  _cli_apply_time_source(node);
  printf("Time source: system (default)\n");
  return CLI_OK;
}

cli_result_e cli_cmd_time_source_show(cli_node_t* node) {
  if (node == NULL || !node->initialized) return CLI_ERR_NOT_INIT;
  if (node->time_source_mode == CLI_TIME_SOURCE_HTTPS) {
    printf("time source: https: %s\n",
           node->https_url[0] != '\0' ? node->https_url
                                      : CRABS_TIME_SOURCE_DEFAULT_URL);
  } else {
    printf("time source: system (default)\n");
  }
  return CLI_OK;
}

// ============================================================
// Machine Blueprint Authoring (lineage v1.7)
// ============================================================
//
// A machine blueprint is authored as a NODE-RESIDENT DRAFT: 'machine
// blueprint new' opens it, item/policy/dedup append to it, 'save' runs the
// landed validator plus the wire serializer and writes the .cbp file,
// 'validate' reads a file back through the wire-format parser, and 'drop'
// discards the draft. The draft carries NO machine state — it is the author's
// scratch space; the landed validator (lineage_blueprint_validate) is the
// single structural gate for every surface.

// Map the CLI mode word to the enum (exact table; anything else is
// caller-validated via the out-param before use).
static lineage_trust_mode_e _parse_lineage_trust_mode(const char* word,
                                                      bool* valid) {
  if (strcmp(word, "shared") == 0) {
    *valid = true;
    return LINEAGE_SHARED_ROOT;
  }
  if (strcmp(word, "delegated") == 0) {
    *valid = true;
    return LINEAGE_DELEGATED_COPY;
  }
  if (strcmp(word, "sovereign") == 0) {
    *valid = true;
    return LINEAGE_SOVEREIGN;
  }
  *valid = false;
  return LINEAGE_SHARED_ROOT;
}

static cli_result_e _machine_blueprint_cmd_new(
    cli_node_t* node, const char* child_id, const char* mode_word,
    const char* bootstrap_admin, const char* ttl_text) {
  if (node == NULL || child_id == NULL || mode_word == NULL ||
      bootstrap_admin == NULL || ttl_text == NULL) {
    return CLI_ERR_ARGS;
  }
  bool mode_valid = false;
  lineage_trust_mode_e trust_mode =
      _parse_lineage_trust_mode(mode_word, &mode_valid);
  if (!mode_valid) {
    printf("Error: Invalid trust mode '%s'. Use shared|delegated|sovereign.\n",
           mode_word);
    return CLI_ERR_ARGS;
  }
  // Decimal-only TTL parse (leading '-' is rejected — strtoull would wrap it).
  if (ttl_text[0] < '0' || ttl_text[0] > '9') {
    printf("Error: attestation_ttl_ms must be a decimal integer.\n");
    return CLI_ERR_ARGS;
  }
  char* ttl_end = NULL;
  unsigned long long ttl_value = strtoull(ttl_text, &ttl_end, 10);
  if (*ttl_end != '\0') {
    printf("Error: attestation_ttl_ms must be a decimal integer.\n");
    return CLI_ERR_ARGS;
  }
  // Fixed-capacity id fields: an overlong id would silently truncate to a
  // DIFFERENT machine identity — refuse at the argument level instead.
  if (strlen(child_id) >= CRABS_MAX_USER_ID ||
      strlen(bootstrap_admin) >= CRABS_MAX_USER_ID) {
    printf("Error: child_id and bootstrap_admin must be shorter than %d "
           "characters.\n", CRABS_MAX_USER_ID);
    return CLI_ERR_ARGS;
  }

  cli_node_blueprint_clear(node);
  machine_blueprint_t* draft = machine_blueprint_create();
  if (draft == NULL) return CLI_ERR_EXEC;
  snprintf(draft->child_id, sizeof(draft->child_id), "%s", child_id);
  draft->trust_mode = trust_mode;
  snprintf(draft->bootstrap_admin, sizeof(draft->bootstrap_admin), "%s",
           bootstrap_admin);
  draft->attestation_ttl_ms = (uint64_t)ttl_value;
  node->blueprint_draft = draft;

  printf("Blueprint draft opened for '%s' (mode %s, admin %s, "
         "attestation ttl %llu ms).\n",
         draft->child_id, lineage_mode_name(trust_mode), bootstrap_admin,
         (unsigned long long)ttl_value);
  return CLI_OK;
}

static cli_result_e _machine_blueprint_require_draft(cli_node_t* node) {
  if (node == NULL || !node->initialized) return CLI_ERR_NOT_INIT;
  if (node->blueprint_draft == NULL) {
    printf("Error: no blueprint draft open. Run 'machine blueprint new' "
           "first.\n");
    return CLI_ERR_ARGS;
  }
  return CLI_OK;
}

static cli_result_e _machine_blueprint_cmd_item(cli_node_t* node,
                                                const char* name,
                                                const char* data_type_word,
                                                const char* crdt_type_word,
                                                const char* domain_word,
                                                const char* writer_word,
                                                const char* module_word) {
  cli_result_e draft_result = _machine_blueprint_require_draft(node);
  if (draft_result != CLI_OK) return draft_result;
  if (name == NULL || data_type_word == NULL || crdt_type_word == NULL) {
    return CLI_ERR_ARGS;
  }

  // The same string→enum tables the 'item add' command uses (shared single
  // source in this file).
  data_type_e data_type = _parse_data_type(data_type_word);
  crdt_type_e crdt_type = _parse_crdt_type(crdt_type_word);

  // Write-domain declaration (write-domains v1): omitting the domain word
  // reproduces blueprint_add_item (FREE_MERGE, no writer) exactly. The
  // writer slot takes "-" for none; the module slot is decimal, 0 = unset
  // (the only legal value — v1 ships no ordering modules).
  if (domain_word == NULL || strcmp(domain_word, "free") == 0) {
    if (writer_word != NULL && strcmp(writer_word, "-") != 0) {
      printf("Error: writer requires the sovereign domain.\n");
      return CLI_ERR_ARGS;
    }
    crabs_error_e err = blueprint_add_item(node->blueprint_draft, name,
                                           data_type, crdt_type);
    if (err != CRABS_SUCCESS) {
      printf("Error: %s\n", cli_error_string(err));
      return CLI_ERR_EXEC;
    }
    printf("Blueprint item '%s' added (type 0x%02x, crdt 0x%02x, free).\n",
           name, data_type, crdt_type);
    return CLI_OK;
  }

  crabs_write_domain_e write_domain;
  if (strcmp(domain_word, "sovereign") == 0) {
    write_domain = CRABS_DOMAIN_SOVEREIGN;
  } else if (strcmp(domain_word, "group") == 0) {
    write_domain = CRABS_DOMAIN_GROUP_ORDERED;
  } else {
    printf("Error: unknown domain '%s' (free|sovereign|group).\n",
           domain_word);
    return CLI_ERR_ARGS;
  }
  const char* writer = NULL;
  if (writer_word != NULL && strcmp(writer_word, "-") != 0) {
    writer = writer_word;
  }
  if (write_domain == CRABS_DOMAIN_SOVEREIGN && writer == NULL) {
    printf("Error: sovereign domain requires a <writer> (the item's "
           "single-writer user id).\n");
    return CLI_ERR_ARGS;
  }
  uint8_t ordering_module = 0;
  if (module_word != NULL) {
    char* parse_end = NULL;
    unsigned long parsed = strtoul(module_word, &parse_end, 10);
    if (parse_end == module_word || *parse_end != '\0' || parsed > 255) {
      printf("Error: ordering module must be a number 0..255 ('-' or omit "
             "for unset).\n");
      return CLI_ERR_ARGS;
    }
    ordering_module = (uint8_t)parsed;
  } else if (write_domain == CRABS_DOMAIN_GROUP_ORDERED) {
    // A domain word alone cannot declare a group item ambiguously — the
    // module slot must be explicit (even though only 0 is legal in v1).
    printf("Error: group domain requires the <module> argument "
           "(0 = unset; v1 ships no ordering modules).\n");
    return CLI_ERR_ARGS;
  }

  crabs_error_e err = blueprint_add_item_with_domain(node->blueprint_draft,
                                                     name, data_type,
                                                     crdt_type, write_domain,
                                                     writer, ordering_module);
  if (err != CRABS_SUCCESS) {
    printf("Error: %s\n", cli_error_string(err));
    return CLI_ERR_EXEC;
  }
  printf("Blueprint item '%s' added (type 0x%02x, crdt 0x%02x, %s).\n",
         name, data_type, crdt_type, _write_domain_word(write_domain));
  return CLI_OK;
}

static cli_result_e _machine_blueprint_cmd_policy(cli_node_t* node,
                                                  const char* operation,
                                                  const char* expression) {
  cli_result_e draft_result = _machine_blueprint_require_draft(node);
  if (draft_result != CLI_OK) return draft_result;
  if (operation == NULL || expression == NULL) return CLI_ERR_ARGS;

  // blueprint_add_policy parses the expression with the landed validator
  // immediately — a malformed authorization never reaches the draft.
  crabs_error_e err = blueprint_add_policy(node->blueprint_draft, operation,
                                           expression);
  if (err != CRABS_SUCCESS) {
    printf("Error: %s\n", cli_error_string(err));
    return CLI_ERR_EXEC;
  }
  printf("Blueprint policy added: %s -> %s\n", operation, expression);
  return CLI_OK;
}

// dedup_arg carries the dedup-type-specific extra (tracker_path for
// PER_USER, flag_path for GLOBAL, condition for CUSTOM; rejected for NONE).
static cli_result_e _machine_blueprint_cmd_dedup(
    cli_node_t* node, const char* op_type, const char* dedup_word,
    const char* dedup_arg, const char* rejection_message) {
  cli_result_e draft_result = _machine_blueprint_require_draft(node);
  if (draft_result != CLI_OK) return draft_result;
  if (op_type == NULL || dedup_word == NULL) return CLI_ERR_ARGS;

  bool dedup_valid = false;
  dedup_type_e dedup_type = _parse_dedup_type(dedup_word, &dedup_valid);
  if (!dedup_valid) {
    printf("Error: Invalid dedup type '%s'. Use none|per_user|global|custom.\n",
           dedup_word);
    return CLI_ERR_ARGS;
  }
  if (dedup_type == DEDUP_PER_USER && dedup_arg == NULL) {
    printf("Error: per_user dedup requires a tracker_path.\n");
    return CLI_ERR_ARGS;
  }
  if (dedup_type == DEDUP_GLOBAL && dedup_arg == NULL) {
    printf("Error: global dedup requires a flag_path.\n");
    return CLI_ERR_ARGS;
  }
  if (dedup_type == DEDUP_CUSTOM && dedup_arg == NULL) {
    printf("Error: custom dedup requires a condition expression.\n");
    return CLI_ERR_ARGS;
  }
  if (dedup_type == DEDUP_NONE && dedup_arg != NULL) {
    printf("Error: none dedup takes no tracker/flag/condition argument.\n");
    return CLI_ERR_ARGS;
  }

  dedup_spec_t dedup;
  memset(&dedup, 0, sizeof(dedup));
  dedup.type = dedup_type;
  if (dedup_type == DEDUP_PER_USER) {
    strncpy(dedup.tracker_path, dedup_arg, sizeof(dedup.tracker_path) - 1);
  } else if (dedup_type == DEDUP_GLOBAL) {
    strncpy(dedup.flag_path, dedup_arg, sizeof(dedup.flag_path) - 1);
  } else if (dedup_type == DEDUP_CUSTOM) {
    strncpy(dedup.condition, dedup_arg, sizeof(dedup.condition) - 1);
  }
  if (rejection_message != NULL) {
    strncpy(dedup.rejection_message, rejection_message,
            sizeof(dedup.rejection_message) - 1);
  }

  crabs_error_e err = blueprint_add_op_type_def(node->blueprint_draft, op_type,
                                                &dedup);
  if (err != CRABS_SUCCESS) {
    printf("Error: %s\n", cli_error_string(err));
    return CLI_ERR_EXEC;
  }
  printf("Blueprint op type '%s' added (dedup %s).\n", op_type, dedup_word);
  return CLI_OK;
}

static cli_result_e _machine_blueprint_cmd_save(cli_node_t* node,
                                                const char* path) {
  cli_result_e draft_result = _machine_blueprint_require_draft(node);
  if (draft_result != CLI_OK) return draft_result;
  if (path == NULL) return CLI_ERR_ARGS;

  crabs_error_e err = lineage_blueprint_validate(node->blueprint_draft);
  if (err != CRABS_SUCCESS) {
    printf("Error: blueprint validation failed: %s\n", cli_error_string(err));
    return CLI_ERR_EXEC;
  }

  // Binary write of the full wire image — the exact fread/fwrite pattern
  // cli_node_save/load use.
  uint8_t* image = get_memory(CRABS_BLUEPRINT_WIRE_MAX);
  if (image == NULL) return CLI_ERR_EXEC;
  size_t image_len = blueprint_serialize(node->blueprint_draft, image,
                                         CRABS_BLUEPRINT_WIRE_MAX);
  if (image_len == 0) {
    free(image);
    printf("Error: blueprint serialization failed.\n");
    return CLI_ERR_EXEC;
  }

  FILE* blueprint_file = fopen(path, "wb");
  if (blueprint_file == NULL) {
    free(image);
    return CLI_ERR_IO;
  }
  size_t written = fwrite(image, 1, image_len, blueprint_file);
  fclose(blueprint_file);
  free(image);
  if (written != image_len) return CLI_ERR_IO;

  printf("Blueprint for '%s' saved to %s (%zu bytes).\n",
         node->blueprint_draft->child_id, path, image_len);
  return CLI_OK;
}

// Read <file.cbp> fully into memory (cli_node_load's pattern; the fd is the
// file's only owner — the caller frees).
static uint8_t* _read_file_bytes(const char* path, size_t* out_len) {
  FILE* blueprint_file = fopen(path, "rb");
  if (blueprint_file == NULL) return NULL;
  fseek(blueprint_file, 0, SEEK_END);
  long file_size = ftell(blueprint_file);
  fseek(blueprint_file, 0, SEEK_SET);
  if (file_size <= 0) {
    fclose(blueprint_file);
    return NULL;
  }
  size_t file_len = (size_t)file_size;
  uint8_t* data = get_memory(file_len);
  if (data == NULL) {
    fclose(blueprint_file);
    return NULL;
  }
  if (fread(data, 1, file_len, blueprint_file) != file_len) {
    free(data);
    fclose(blueprint_file);
    return NULL;
  }
  fclose(blueprint_file);
  *out_len = file_len;
  return data;
}

static cli_result_e _machine_blueprint_cmd_validate(cli_node_t* node,
                                                    const char* path) {
  if (node == NULL || !node->initialized) return CLI_ERR_NOT_INIT;
  if (path == NULL) return CLI_ERR_ARGS;

  size_t file_len = 0;
  uint8_t* data = _read_file_bytes(path, &file_len);
  if (data == NULL) return CLI_ERR_IO;

  // The wire-format parser verifies the embedded blueprint hash — a tampered
  // body can never pass — and applies the structural bounds.
  machine_blueprint_t* blueprint = blueprint_deserialize(data, file_len);
  free(data);
  if (blueprint == NULL) {
    printf("Error: %s is not a readable blueprint file.\n", path);
    return CLI_ERR_EXEC;
  }

  crabs_error_e err = lineage_blueprint_validate(blueprint);
  if (err != CRABS_SUCCESS) {
    printf("Error: blueprint invalid: %s\n", cli_error_string(err));
    machine_blueprint_destroy(blueprint);
    return CLI_ERR_EXEC;
  }
  printf("Valid: %s (mode %s, %u items, %u policies)\n",
         blueprint->child_id, lineage_mode_name(blueprint->trust_mode),
         blueprint->item_count, blueprint->policy_count);
  machine_blueprint_destroy(blueprint);
  return CLI_OK;
}

// ============================================================
// Machine Lifecycle (lineage v1.7)
// ============================================================
//
// Every mutating command is a REAL operation through the pipeline, exactly
// like 'op submit': the op carries the bootstrap admin as signer, is signed
// with that admin's custodied key, and is dispatched by
// state_machine_execute — the lineage op handler runs only after the op's
// signature and the installed policy (role:admin from lineage_install) both
// pass. The policies and handlers are NOT registered by the CLI: the
// spawning protocol must have called lineage_install on this machine.

// Build a bootstrap-admin-signed lineage op with `payload` (copied) and run
// it through the pipeline via _op_sign_and_execute. `command_name` is the
// operator-facing subcommand word used in error messages.
// The op's HANDLER is a runtime registration (lineage_install) and the op's
// policy/type-definition are durable state, so a reloaded machine that was
// not re-installed in this process would pass authorization and then hit the
// engine's declared-but-unimplemented refusal (the lineage ops carry no
// resources, so the engine fails a handler-less one with
// CRABS_ERR_RESOURCE_NOT_FOUND). Gate the command on the handler being
// present anyway: the refusal names lineage_install and what to do about it
// instead of surfacing a generic not-found from deep inside the engine.
static cli_result_e _machine_lifecycle_op_submit(cli_node_t* node,
                                                 const char* op_type,
                                                 const uint8_t* payload,
                                                 size_t payload_size,
                                                 const char* command_name) {
  if (state_machine_find_handler(&node->attr_machine->base_state,
                                 op_type) == NULL) {
    printf("Error: the '%s' op handler is not installed on this machine — "
           "the lineage ops are runtime registrations; the spawning protocol "
           "must call lineage_install on the (re)loaded machine first.\n",
           command_name);
    return CLI_ERR_EXEC;
  }

  operation_t* op = operation_create(op_type);
  if (op == NULL) {
    printf("Error: Failed to build the %s operation.\n", command_name);
    return CLI_ERR_EXEC;
  }
  // A zero/partial uuid would hand the dedup layer a replay-collision hazard,
  // so a CSPRNG failure refuses the op outright.
  if (crypto_random_bytes(op->uuid, CRABS_UUID_SIZE) != CRABS_SUCCESS) {
    operation_destroy(op);
    printf("Error: CSPRNG failure while assigning %s uuid.\n", command_name);
    return CLI_ERR_EXEC;
  }
  if (payload != NULL && payload_size > 0) {
    op->payload = get_clear_memory(payload_size);
    memcpy(op->payload, payload, payload_size);
    op->payload_size = (uint32_t)payload_size;
  }
  strncpy(op->signer_id, node->attr_machine->base_state.config.bootstrap_admin,
          CRABS_MAX_USER_ID - 1);

  crabs_error_e err = _op_sign_and_execute(node, op);
  operation_destroy(op);
  if (err != CRABS_SUCCESS) {
    printf("Error: machine %s failed: %s\n", command_name,
           cli_error_string(err));
    return CLI_ERR_EXEC;
  }
  return CLI_OK;
}

static cli_result_e _machine_cmd_spawn(cli_node_t* node, const char* path) {
  if (node == NULL || !node->initialized || node->attr_machine == NULL)
    return CLI_ERR_NOT_INIT;
  if (path == NULL) return CLI_ERR_ARGS;

  size_t file_len = 0;
  uint8_t* data = _read_file_bytes(path, &file_len);
  if (data == NULL) return CLI_ERR_IO;
  // The raw blueprint wire image is the op payload — the
  // __spawn_machine__ handler deserializes + hash-verifies it and refuses
  // anything malformed (parse failures surface as CLI_ERR_EXEC).
  cli_result_e result = _machine_lifecycle_op_submit(
      node, CRABS_LINEAGE_OP_SPAWN, data, file_len, "spawn");
  free(data);
  if (result != CLI_OK) return result;

  const child_manifest_entry_t* entries = NULL;
  uint32_t count = lineage_query_children(&node->attr_machine->base_state,
                                          &entries);
  printf("Machine spawned from %s. Child manifest now holds %u children.\n",
         path, count);
  return CLI_OK;
}

static cli_result_e _machine_cmd_children(cli_node_t* node) {
  if (node == NULL || !node->initialized || node->attr_machine == NULL)
    return CLI_ERR_NOT_INIT;

  const child_manifest_entry_t* entries = NULL;
  uint32_t count = lineage_query_children(&node->attr_machine->base_state,
                                          &entries);
  if (count == 0) {
    printf("No children manifested on this machine.\n");
    return CLI_OK;
  }
  printf("%-16s %-14s %-20s %-9s %-10s %s\n", "child_id", "mode", "status",
         "resident", "provenance", "ttl_ms");
  for (uint32_t entry_index = 0; entry_index < count; entry_index++) {
    bool resident = lineage_query_resident_child(
        &node->attr_machine->base_state,
        entries[entry_index].child_id) != NULL;
    // A10-L1: re-verify the genesis attestation against the node's current
    // key — every manifest byte is checkable (the stored hash is the ECDSA
    // digest), so only ok/failed occur; see lineage_verify_child_provenance.
    crabs_error_e provenance = lineage_verify_child_provenance(
        &node->attr_machine->base_state, entries[entry_index].child_id);
    printf("%-16s %-14s %-20s %-9s %-10s %llu\n",
           entries[entry_index].child_id,
           lineage_mode_name(entries[entry_index].mode),
           lineage_status_name(entries[entry_index].status),
           resident ? "yes" : "no",
           provenance == CRABS_SUCCESS ? "ok" : "failed",
           (unsigned long long)entries[entry_index].attestation_ttl_ms);
  }
  return CLI_OK;
}

// Shared body of dissolve / withdraw / revoke-attestation: the three ops
// carry the same payload shape — the raw child_id string bytes (no NUL; the
// handler's reader mirrors this exactly). An overlong id is refused at the
// argument level rather than silently truncating to a different child.
static cli_result_e _machine_cmd_child_targeted_op(
    cli_node_t* node, const char* command_name, const char* op_type,
    const char* child_id) {
  if (node == NULL || !node->initialized || node->attr_machine == NULL)
    return CLI_ERR_NOT_INIT;
  if (child_id == NULL || child_id[0] == '\0') return CLI_ERR_ARGS;
  if (strlen(child_id) >= CRABS_MAX_USER_ID) {
    printf("Error: child_id must be shorter than %d characters.\n",
           CRABS_MAX_USER_ID);
    return CLI_ERR_ARGS;
  }
  return _machine_lifecycle_op_submit(node, op_type,
                                      (const uint8_t*)child_id,
                                      strlen(child_id), command_name);
}

// 'machine attest': mint a parent-signed, ttl-bounded attestation for a
// child-user pair DIRECTLY through crabs_issue_attestation (not an op —
// attestations are transport material the child carries, not state changes).
// The machine never reads the wall clock: now_ms comes from its own time
// source (state_get_time_ms), and the ttl comes from the manifest entry.
// The wire image is printed as hex for out-of-band transport.
static cli_result_e _machine_cmd_attest(cli_node_t* node, const char* child_id,
                                        const char* user_id,
                                        const char* attributes) {
  if (node == NULL || !node->initialized || node->attr_machine == NULL)
    return CLI_ERR_NOT_INIT;
  if (child_id == NULL || user_id == NULL || attributes == NULL ||
      child_id[0] == '\0') {
    return CLI_ERR_ARGS;
  }
  if (strlen(child_id) >= CRABS_MAX_USER_ID ||
      strlen(user_id) >= CRABS_MAX_USER_ID) {
    printf("Error: child_id and user_id must be shorter than %d "
           "characters.\n", CRABS_MAX_USER_ID);
    return CLI_ERR_ARGS;
  }

  uint64_t now_ms = 0;
  if (!state_get_time_ms(&node->attr_machine->base_state, &now_ms)) {
    printf("Error: the machine has no valid time source; an attestation "
           "cannot be bounded.\n");
    return CLI_ERR_EXEC;
  }

  // Value struct on this stack frame: the issued attestation owns only its
  // heap signature block, released by attestation_clear (attestation_destroy
  // would free the stack address itself).
  attestation_t attestation = {0};
  crabs_error_e err = crabs_issue_attestation(
      &node->attr_machine->base_state, &attestation, child_id, user_id,
      attributes, now_ms);
  if (err != CRABS_SUCCESS) {
    printf("Error: attestation issue failed: %s\n", cli_error_string(err));
    return CLI_ERR_EXEC;
  }

  uint8_t wire[CRABS_ATTESTATION_WIRE_MAX];
  size_t wire_len = attestation_serialize(&attestation, wire, sizeof(wire));
  attestation_clear(&attestation);
  if (wire_len == 0) {
    printf("Error: attestation serialization failed.\n");
    return CLI_ERR_EXEC;
  }
  char hex[CRABS_ATTESTATION_WIRE_MAX * 2 + 1];
  cli_bytes_to_hex(wire, wire_len, hex);
  printf("Attestation wire for %s (user %s, %zu bytes), hex:\n%s\n",
         child_id, user_id, wire_len, hex);
  return CLI_OK;
}

// 'machine tombstone': print the parent's signed dissolution tombstone for a
// DISSOLVED child as hex transport material — NOT an op, exactly like
// 'machine attest': the wire crosses operator/process boundaries
// out-of-band, and re-issuing it is harmless (the child's delivery is
// idempotent). The manifest is resolved here first so the honesty-gate
// refusal names the real problem (a tombstone proves a dissolution — it is
// never signed for a child that is not dissolved). NOTE: the signature is
// made with the machine's CURRENT node key — on a reloaded machine the
// operator must have re-imported the node key (cli_node_load_key) first, or
// the child-side delivery will refuse the tombstone as a cryptographic
// mismatch against the parent public key in the persisted binding.
static cli_result_e _machine_cmd_tombstone(cli_node_t* node,
                                           const char* child_id) {
  if (node == NULL || !node->initialized || node->attr_machine == NULL)
    return CLI_ERR_NOT_INIT;
  if (child_id == NULL || child_id[0] == '\0') return CLI_ERR_ARGS;
  if (strlen(child_id) >= CRABS_MAX_USER_ID) {
    printf("Error: child_id must be shorter than %d characters.\n",
           CRABS_MAX_USER_ID);
    return CLI_ERR_ARGS;
  }

  const child_manifest_entry_t* manifest_entry = lineage_find_manifest_entry(
      &node->attr_machine->base_state, child_id);
  if (manifest_entry == NULL) {
    printf("Error: no child manifest entry for %s.\n", child_id);
    return CLI_ERR_EXEC;
  }
  if (manifest_entry->status != LINEAGE_DISSOLVED) {
    printf("Error: %s is not dissolved (status %s) — a tombstone proves a "
           "dissolution; run 'machine dissolve %s' first.\n",
           child_id, lineage_status_name(manifest_entry->status), child_id);
    return CLI_ERR_EXEC;
  }

  uint8_t wire[CRABS_DISSOLUTION_WIRE_MAX];
  size_t wire_len = 0;
  crabs_error_e err = lineage_dissolution_serialize(
      &node->attr_machine->base_state, child_id, wire, sizeof(wire), &wire_len);
  if (err != CRABS_SUCCESS) {
    printf("Error: tombstone serialization failed: %s\n",
           cli_error_string(err));
    return CLI_ERR_EXEC;
  }
  char hex[CRABS_DISSOLUTION_WIRE_MAX * 2 + 1];
  cli_bytes_to_hex(wire, wire_len, hex);
  printf("Dissolution tombstone for %s (%zu bytes), hex:\n%s\n",
         child_id, wire_len, hex);
  return CLI_OK;
}

// 'machine accept-tombstone': the CHILD-side delivery command. Reads a
// tombstone hex file (what 'machine tombstone' printed on the parent),
// extracts the hex run (trailing newline tolerated), decodes it, and submits
// the raw wire bytes as the payload of a __receive_dissolution__ op through
// the standard pipeline (signed by this machine's bootstrap admin — the
// child operator's authorized carriage). The op HANDLER, not the CLI,
// verifies the parent's tombstone signature against the persisted parent
// public key and flips the durable dissolved flag. The hex length is parsed
// dynamically: a tombstone is wider than any fixed read (the seal key's
// 64-char file idiom would truncate it), and the file may carry whitespace.
static cli_result_e _machine_cmd_accept_tombstone(cli_node_t* node,
                                                  const char* path) {
  if (node == NULL || !node->initialized || node->attr_machine == NULL)
    return CLI_ERR_NOT_INIT;
  if (path == NULL) return CLI_ERR_ARGS;

  size_t file_len = 0;
  uint8_t* file_data = _read_file_bytes(path, &file_len);
  if (file_data == NULL) {
    printf("Error: cannot read tombstone file %s.\n", path);
    return CLI_ERR_IO;
  }
  // Work on a NUL-terminated copy so the hex run can be located with string
  // walks; the copy is cleansed + freed right after decoding.
  char* file_text = (char*)get_memory(file_len + 1);
  if (file_text == NULL) {
    free(file_data);
    return CLI_ERR_EXEC;
  }
  memcpy(file_text, file_data, file_len);
  file_text[file_len] = '\0';
  free(file_data);

  // The hex run is bounded by whitespace on both sides.
  char* cursor = file_text;
  while (*cursor != '\0' && isspace((unsigned char)*cursor)) cursor++;
  char* hex_start = cursor;
  while (*cursor != '\0' && !isspace((unsigned char)*cursor)) cursor++;
  char* run_end = cursor;
  // Everything AFTER the first run must be whitespace — a second hex run in
  // the file would make the hand-off ambiguous, so refuse it.
  for (char* tail = run_end; *tail != '\0'; tail++) {
    if (!isspace((unsigned char)*tail)) {
      printf("Error: %s holds more than one hex run — not a readable "
             "tombstone file.\n", path);
      OPENSSL_cleanse(file_text, file_len + 1);
      free(file_text);
      return CLI_ERR_EXEC;
    }
  }
  *run_end = '\0';

  size_t hex_len = strlen(hex_start);
  size_t decoded_len = hex_len / 2;
  // Size window mirrors the op handler's: one id character is the smallest
  // honest tombstone (the legacy fixed-slot form, 3 + 1 + CRABS_SIG_SIZE
  // bytes), a safe id tops out at CRABS_DISSOLUTION_WIRE_MAX (the tagged
  // form reaches it with registry-exact PQ sig sizes).
  if (hex_len % 2 != 0 ||
      decoded_len < 3 + 1 + CRABS_SIG_SIZE ||
      decoded_len > (size_t)CRABS_DISSOLUTION_WIRE_MAX) {
    printf("Error: %s does not hold a tombstone-sized hex image (%zu hex "
           "characters).\n", path, hex_len);
    OPENSSL_cleanse(file_text, file_len + 1);
    free(file_text);
    return CLI_ERR_EXEC;
  }
  uint8_t tombstone_wire[CRABS_DISSOLUTION_WIRE_MAX];
  cli_result_e decode_result =
      cli_hex_to_bytes(hex_start, tombstone_wire, decoded_len);
  OPENSSL_cleanse(file_text, file_len + 1);
  free(file_text);
  if (decode_result != CLI_OK) {
    printf("Error: %s does not hold valid hex tombstone bytes.\n", path);
    return CLI_ERR_EXEC;
  }

  cli_result_e result = _machine_lifecycle_op_submit(
      node, CRABS_LINEAGE_OP_RECEIVE_DISSOLUTION, tombstone_wire,
      decoded_len, "accept-tombstone");
  OPENSSL_cleanse(tombstone_wire, sizeof(tombstone_wire));
  if (result == CLI_OK) {
    printf("Dissolution tombstone accepted — the parent lineage of this "
           "machine is severed.\n");
  }
  return result;
}

// ============================================================
// Command Dispatch
// ============================================================

static void _print_state_usage(void) {
  printf("  state show              Show node state summary\n");
  printf("  state items            List data items\n");
  printf("  state policies         List policies\n");
  printf("  state config           Show machine configuration\n");
  printf("  state accept-unverified  Acknowledge an unsigned (unauthenticated) snapshot\n");
  printf("  state migrate           Re-enroll the bootstrap admin on a legacy (pre-v10) snapshot\n");
}

// Audit: mutating an unauthenticated (unsigned) snapshot is risky but
// recoverable without signature laundering — the hard gate is at save time
// (cli_node_save refuses until 'state accept-unverified'). Warn once on the
// first mutating command so the operator cannot miss the provenance problem.
static void _warn_first_unauthenticated_mutation(cli_node_t* node, const char* cmd,
                                                 const char* sub) {
  if (node == NULL || !node->loaded_unauthenticated || node->unauth_warning_shown) {
    return;
  }

  bool mutating = false;
  if (strcmp(cmd, "item") == 0 && sub != NULL && strcmp(sub, "add") == 0) {
    mutating = true;
  } else if (strcmp(cmd, "policy") == 0 && sub != NULL && strcmp(sub, "add") == 0) {
    mutating = true;
  } else if (strcmp(cmd, "compact") == 0) {
    mutating = true;
  } else if (strcmp(cmd, "user") == 0 && sub != NULL && strcmp(sub, "list") != 0) {
    mutating = true;
  } else if (strcmp(cmd, "key") == 0 && sub != NULL &&
             (strcmp(sub, "refresh") == 0 || strcmp(sub, "revoke") == 0)) {
    mutating = true;
  } else if (strcmp(cmd, "op") == 0 && sub != NULL &&
             (strcmp(sub, "submit") == 0 || strcmp(sub, "define") == 0)) {
    mutating = true;
  } else if (strcmp(cmd, "machine") == 0 && sub != NULL &&
             (strcmp(sub, "spawn") == 0 || strcmp(sub, "dissolve") == 0 ||
              strcmp(sub, "withdraw") == 0 ||
              strcmp(sub, "revoke-attestation") == 0 ||
              strcmp(sub, "accept-tombstone") == 0 ||
              // A10-M8: every blueprint subcommand writes (or discards) the
              // spawn draft held on this node — a mutation even though
              // nothing is saved.
              strcmp(sub, "blueprint") == 0)) {
    mutating = true;
  } else if (strcmp(cmd, "state") == 0 && sub != NULL &&
             strcmp(sub, "migrate") == 0) {
    // A10-M8: the operator runs this as 'state migrate' (the STATE
    // dispatcher routes the migrate subcommand to cli_cmd_machine_migrate) —
    // it re-enrolls the bootstrap admin into the user registry.
    mutating = true;
  }
  // 'machine attest' and 'machine tombstone' are deliberately NOT warnings:
  // both only mint/print off-chain transport material and change no state.

  if (!mutating) return;
  node->unauth_warning_shown = true;
  fprintf(stderr,
          "WARNING: mutating state loaded from an UNSIGNED (unauthenticated) "
          "snapshot — run 'state accept-unverified' to acknowledge it\n");
}

static void _print_user_usage(void) {
  printf("  user register <id> <pubkey_hex>   Register a new user\n");
  printf("  user list                          List all users\n");
  printf("  user grant <id> <role> [value]     Grant role to user\n");
  printf("  user revoke <id> <role>            Revoke role from user\n");
  printf("  user suspend <id>                  Suspend a user\n");
}

static void _print_item_usage(void) {
  printf("  item add <name> <type>   Add a data item (counter|pn_counter|set|2p_set|register|document|resource|one_shot_set|one_shot_flag)\n");
  printf("  item list                 List data items\n");
  printf("  item info <name>          Show an item's write domain (free|sovereign|group), writer, chain seq, module, forks\n");
}

static void _print_policy_usage(void) {
  printf("  policy add <operation> <expression>   Add a policy\n");
}

static void _print_raft_usage(void) {
  printf("  raft attach <node_id> [peer_id ...]   Attach the ordering module (members listed, self included)\n");
  printf("  raft status                           Term, leader, commit tip, members, pending/shelf counts\n");
}

static void _print_key_usage(void) {
  printf("  key generate                Generate a new ECDSA keypair\n");
  printf("  key import <hex|->          Import the node private key after a load\n");
  printf("  key import --scheme <scheme> [--public-key <pk_hex>] <hex|->\n");
  printf("                              Scheme-aware import (secp256k1|p384|mldsa65;\n");
  printf("                              default secp256k1). The public half is\n");
  printf("                              derived for EC schemes; mldsa65 requires it\n");
  printf("                              via --public-key (pairing is probed).\n");
  printf("                              (64 hex chars; '-' reads one line from stdin)\n");
  printf("  key refresh <user_id>       Refresh ABE key for a user\n");
  printf("  key revoke <user_id>        Revoke and rotate keys for a user\n");
}

static void _print_time_source_usage(void) {
  printf("  time-source https [url]   Use the authenticated HTTPS time source\n");
  printf("                            (url optional; default %s;\n",
         CRABS_TIME_SOURCE_DEFAULT_URL);
  printf("                            an unreachable source fails closed: no local-clock fallback)\n");
  printf("  time-source system        Revert to the local system clock (default)\n");
  printf("  time-source show          Show the current time source selection\n");
}

static void _print_op_usage(void) {
  printf("  op submit <type> [payload_hex] [signer_id]           Submit an operation\n");
  printf("  op define <op_type> <dedup_type> [tracker|flag|condition]  Define operation type with dedup\n");
  printf("  op check-dedup <op_type> [signer_id]                 Check dedup for operation type\n");
  printf("  compact                       Run compaction on all items\n");
}

static void _print_machine_usage(void) {
  printf("  machine blueprint new <child_id> <shared|delegated|sovereign> <bootstrap_admin> <attestation_ttl_ms>\n");
  printf("                                       Open a machine blueprint draft on this node\n");
  printf("  machine blueprint item <name> <data_type> <crdt_type> [free|sovereign|group] [writer|-] [module]\n");
  printf("                                       Append a data item (write domain declared at mint; '-' = no writer)\n");
  printf("  machine blueprint policy <operation> <expression>      Append an authorization policy\n");
  printf("  machine blueprint dedup <op_type> <dedup_type> [tracker_path|flag_path|condition] [rejection_message]\n");
  printf("                                       Append an operation type definition\n");
  printf("  machine blueprint save <file.cbp>      Validate and write the draft to a blueprint file\n");
  printf("  machine blueprint validate <file.cbp>  Validate a saved blueprint file\n");
  printf("  machine blueprint drop                 Discard the current draft\n");
  printf("  machine spawn <file.cbp>               Spawn a child machine from a saved blueprint file\n");
  printf("  machine children                       List the child manifest (mode, status, resident, provenance, ttl_ms)\n");
  printf("  machine dissolve <child_id>            Dissolve a non-sovereign child\n");
  printf("  machine withdraw <child_id>            Withdraw a sovereign child's genesis stake\n");
  printf("  machine revoke-attestation <child_id>  Stop issuing attestations for a child\n");
  printf("  machine attest <child_id> <user_id> <attributes>\n");
  printf("                                        Mint and print a parent-signed user attestation\n");
  printf("  machine tombstone <child_id>           Print the dissolution tombstone hex for a DISSOLVED child\n");
  printf("  machine accept-tombstone <file>        Deliver a tombstone hex file: sever this machine's parent lineage\n");
  printf("\n  Note: the lineage op handlers/policies must be installed on this\n");
  printf("  machine first (lineage_install) — spawn and lifecycle ops fail otherwise.\n");
}

// The 'machine blueprint' subcommand dispatch (split out of cli_dispatch to
// keep the machine block readable). Same contract as before: the matched
// subcommand's result, or CLI_ERR_ARGS with usage on unknown/short args.
static cli_result_e _dispatch_machine_blueprint(cli_node_t* node, int argc,
                                                char** argv) {
  const char* sub = argv[3];
  if (strcmp(sub, "new") == 0) {
    if (argc < 8) {
      printf("Usage: machine blueprint new <child_id> "
             "<shared|delegated|sovereign> <bootstrap_admin> "
             "<attestation_ttl_ms>\n");
      return CLI_ERR_ARGS;
    }
    return _machine_blueprint_cmd_new(node, argv[4], argv[5], argv[6],
                                      argv[7]);
  }
  if (strcmp(sub, "item") == 0) {
    if (argc < 7 || argc > 10) {
      printf("Usage: machine blueprint item <name> <data_type> <crdt_type> "
             "[free|sovereign|group] [writer|-] [module]\n");
      return CLI_ERR_ARGS;
    }
    return _machine_blueprint_cmd_item(node, argv[4], argv[5], argv[6],
                                       argc > 7 ? argv[7] : NULL,
                                       argc > 8 ? argv[8] : NULL,
                                       argc > 9 ? argv[9] : NULL);
  }
  if (strcmp(sub, "policy") == 0) {
    if (argc < 6) {
      printf("Usage: machine blueprint policy <operation> <expression>\n");
      return CLI_ERR_ARGS;
    }
    // A11-2: the expression is ONE argument; refuse surplus words (silent
    // truncation weakens the policy) with a pointer to quoting.
    if (argc > 6) {
      printf("Error: 'machine blueprint policy' takes exactly <operation> "
             "<expression>.\n"
             "  Quote expressions with spaces, e.g.: machine blueprint policy "
             "myop \"role:admin OR role:member\"\n");
      return CLI_ERR_ARGS;
    }
    return _machine_blueprint_cmd_policy(node, argv[4], argv[5]);
  }
  if (strcmp(sub, "dedup") == 0) {
    if (argc < 6) {
      printf("Usage: machine blueprint dedup <op_type> <dedup_type> "
             "[tracker_path|flag_path|condition] [rejection_message]\n");
      printf("  dedup_type: none|per_user|global|custom\n");
      printf("  For per_user: ... dedup <op_type> per_user <tracker_path>\n");
      printf("  For global:   ... dedup <op_type> global <flag_path>\n");
      printf("  For custom:   ... dedup <op_type> custom <condition>\n");
      printf("  For none:     ... dedup <op_type> none\n");
      return CLI_ERR_ARGS;
    }
    // A11-2: condition (custom) and rejection_message are each ONE argument;
    // refuse surplus words (silent truncation changes the guard textually)
    // with a pointer to quoting.
    if (argc > 8) {
      printf("Error: surplus arguments. Quote a custom <condition> or "
             "<rejection_message> that contains spaces.\n");
      return CLI_ERR_ARGS;
    }
    return _machine_blueprint_cmd_dedup(node, argv[4], argv[5],
                                        argc > 6 ? argv[6] : NULL,
                                        argc > 7 ? argv[7] : NULL);
  }
  if (strcmp(sub, "save") == 0) {
    if (argc < 5) {
      printf("Usage: machine blueprint save <file.cbp>\n");
      return CLI_ERR_ARGS;
    }
    return _machine_blueprint_cmd_save(node, argv[4]);
  }
  if (strcmp(sub, "validate") == 0) {
    if (argc < 5) {
      printf("Usage: machine blueprint validate <file.cbp>\n");
      return CLI_ERR_ARGS;
    }
    return _machine_blueprint_cmd_validate(node, argv[4]);
  }
  if (strcmp(sub, "drop") == 0) {
    cli_node_blueprint_clear(node);
    return CLI_OK;
  }
  printf("Unknown machine blueprint subcommand: %s\n", sub);
  _print_machine_usage();
  return CLI_ERR_ARGS;
}

void cli_print_usage(const char* prog) {
  printf("CRABS - Cryptographic Resource Authorization & Binding System\n\n");
  printf("Usage: %s <command> [subcommand] [args]\n\n", prog);
  printf("Commands:\n");
  printf("  init <admin_id>          Initialize a new CRABS node\n");
  printf("    [--node-key-scheme secp256k1|p384|mldsa65]\n");
  printf("      Node identity scheme (default secp256k1). p384/mldsa65 sign\n");
  printf("      operations and snapshots with a PQ-era identity, but the\n");
  printf("      attestation/tombstone/genesis/key-envelope artifact families\n");
  printf("      still require a secp256k1 node key and refuse other schemes.\n");
  printf("  load <path>              Load node state from file\n");
  printf("  load-sealed <path> <keyfile>  Load state and restore its sealed master key\n");
  printf("  save <path>              Save node state to file (requires an imported seal key)\n");
  printf("  seal-key import <keyfile>  Import the at-rest seal key (64 hex chars; in memory only)\n");
  _print_state_usage();
  _print_user_usage();
  _print_item_usage();
  _print_policy_usage();
  _print_key_usage();
  _print_op_usage();
  _print_machine_usage();
  _print_time_source_usage();
  _print_raft_usage();
  printf("  compact                 Run tombstone compaction on all items\n");
  // Audit A10-7b: single-shot mode destroys the node at process exit, so
  // multi-command flows (load → seal-key import → mutate → save) only work
  // in an interactive shell session.
  printf("  shell                   Interactive shell: many commands, one live node\n");
  printf("\n  help                     Show this help message\n");
}

// Audit M-9: a seal key is a bearer credential at rest; the state-save path
// already fchmods its output to 0600 (cli_node_save_state). Reading a key
// file that is group/world-readable or owned by another user would silently
// import material any local account may have tampered with — refuse fail-
// closed unless the operator passes --insecure-key-file on the same command.
static bool _cli_argv_has_insecure_key_file(int argc, char** argv) {
  for (int arg_index = 0; arg_index < argc; arg_index++) {
    if (strcmp(argv[arg_index], "--insecure-key-file") == 0) return true;
  }
  return false;
}

static cli_result_e cli_read_seal_key_file(const char* key_path, char* hex_out,
                                           bool permit_insecure) {
  if (key_path == NULL || hex_out == NULL) return CLI_ERR_ARGS;
  FILE* seal_file = fopen(key_path, "r");
  if (seal_file == NULL) return CLI_ERR_IO;
  struct stat key_file_stat;
  if (fstat(fileno(seal_file), &key_file_stat) != 0) {
    fclose(seal_file);
    return CLI_ERR_IO;
  }
  const char* insecure_reason = NULL;
  if ((key_file_stat.st_mode & 0077) != 0) {
    insecure_reason = "group/world-readable";
  } else if (key_file_stat.st_uid != geteuid()) {
    insecure_reason = "owned by another user";
  }
  if (insecure_reason != NULL && !permit_insecure) {
    fclose(seal_file);
    fprintf(stderr,
            "ERROR: key file '%s' is %s — refusing to import. "
            "chmod 600 the file and correct its owner, or re-run with "
            "--insecure-key-file to accept the risk.\n",
            key_path, insecure_reason);
    return CLI_ERR_EXEC;
  }
  if (insecure_reason != NULL) {
    fprintf(stderr,
            "WARNING: importing a %s key file (--insecure-key-file).\n",
            key_path);
  }
  if (fread(hex_out, 1, 64, seal_file) != 64) {
    fclose(seal_file);
    return CLI_ERR_IO;
  }
  fclose(seal_file);
  return CLI_OK;
}

cli_result_e cli_dispatch(cli_node_t* node, int argc, char** argv) {
  if (argc < 2) {
    cli_print_usage(argv[0]);
    return CLI_ERR_ARGS;
  }

  const char* cmd = argv[1];

  // Commands that don't need an initialized node
  if (strcmp(cmd, "help") == 0) {
    cli_print_usage(argv[0]);
    return CLI_OK;
  }

  if (strcmp(cmd, "key") == 0 && argc >= 3 && strcmp(argv[2], "generate") == 0) {
    return cli_cmd_key_generate();
  }

  // Commands that need an initialized node
  if (strcmp(cmd, "init") == 0) {
    if (argc < 3 || argc > 7) {
      printf("Usage: %s init <admin_id> [--node-key-scheme secp256k1|p384|mldsa65]\n",
             argv[0]);
      return CLI_ERR_ARGS;
    }
    // P2 Task 5: opt-in node identity scheme. Default stays secp256k1
    // (behavior-preserving: the fixed-wire artifact families — attestations,
    // tombstones, genesis signatures, key envelopes — refuse non-secp256k1
    // identities, so p384/mldsa65 machines sign ops and snapshots but are
    // documented as unable to mint those artifact families).
    signature_scheme_e node_key_scheme = ECDSA_SECP256K1;
    for (int arg_index = 3; arg_index < argc; arg_index++) {
      if (strcmp(argv[arg_index], "--node-key-scheme") != 0) {
        printf("Error: unknown init option '%s'.\n", argv[arg_index]);
        return CLI_ERR_ARGS;
      }
      if (arg_index + 1 >= argc) {
        printf("Error: --node-key-scheme needs a value "
               "(secp256k1|p384|mldsa65).\n");
        return CLI_ERR_ARGS;
      }
      const char* scheme_word = argv[++arg_index];
      if (strcmp(scheme_word, "secp256k1") == 0) {
        node_key_scheme = ECDSA_SECP256K1;
      } else if (strcmp(scheme_word, "p384") == 0) {
        node_key_scheme = ECDSA_P384;
      } else if (strcmp(scheme_word, "mldsa65") == 0) {
        node_key_scheme = DILITHIUM_3;
      } else {
        printf("Error: unknown --node-key-scheme '%s' "
               "(expected secp256k1, p384, or mldsa65).\n", scheme_word);
        return CLI_ERR_ARGS;
      }
    }
    return cli_node_init_ex(node, argv[2], node_key_scheme);
  }

  if (strcmp(cmd, "load") == 0) {
    if (argc < 3) {
      printf("Usage: %s load <path>\n", argv[0]);
      return CLI_ERR_ARGS;
    }
    return cli_node_load(node, argv[2]);
  }

  if (strcmp(cmd, "save") == 0) {
    if (argc < 3) {
      printf("Usage: %s save <path>\n", argv[0]);
      return CLI_ERR_ARGS;
    }
    return cli_node_save(node, argv[2]);
  }

  if (strcmp(cmd, "seal-key") == 0) {
    if (argc >= 3 && strcmp(argv[2], "import") == 0) {
      if (argc < 4) {
        printf("Usage: %s seal-key import <keyfile with 64 hex chars>\n", argv[0]);
        return CLI_ERR_ARGS;
      }
      char hex[65] = {0};
      cli_result_e read_rc = cli_read_seal_key_file(
          argv[3], hex, _cli_argv_has_insecure_key_file(argc, argv));
      if (read_rc != CLI_OK) return read_rc;
      cli_result_e result = cli_node_set_seal_key(node, hex);
      OPENSSL_cleanse(hex, sizeof(hex));
      if (result == CLI_OK) printf("Seal key imported (in memory only).\n");
      return result;
    }
    printf("Usage: %s seal-key import <keyfile>\n", argv[0]);
    return CLI_ERR_ARGS;
  }

  if (strcmp(cmd, "load-sealed") == 0) {
    if (argc < 4) {
      printf("Usage: %s load-sealed <path> <seal-key-file>\n", argv[0]);
      return CLI_ERR_ARGS;
    }
    char hex[65] = {0};
    cli_result_e read_rc = cli_read_seal_key_file(
        argv[3], hex, _cli_argv_has_insecure_key_file(argc, argv));
    if (read_rc != CLI_OK) return read_rc;
    cli_result_e result = cli_node_load_sealed(node, argv[2], hex);
    OPENSSL_cleanse(hex, sizeof(hex));
    return result;
  }

  // Check for known commands before init gate
  if (strcmp(cmd, "state") != 0 && strcmp(cmd, "user") != 0 &&
      strcmp(cmd, "item") != 0 && strcmp(cmd, "policy") != 0 &&
      strcmp(cmd, "key") != 0 && strcmp(cmd, "op") != 0 &&
      strcmp(cmd, "machine") != 0 && strcmp(cmd, "compact") != 0 &&
      strcmp(cmd, "time-source") != 0 && strcmp(cmd, "raft") != 0 &&
      strcmp(cmd, "seal-key") != 0 && strcmp(cmd, "load-sealed") != 0) {
    printf("Unknown command: %s\n", cmd);
    cli_print_usage(argv[0]);
    return CLI_ERR_ARGS;
  }

  // All remaining commands need an initialized node
  if (!node->initialized) {
    printf("Error: Node not initialized. Run '%s init <admin_id>' first.\n", argv[0]);
    return CLI_ERR_NOT_INIT;
  }

  // Audit: warn once before the first mutating command on an unauthenticated
  // snapshot (the hard gate is at save time).
  _warn_first_unauthenticated_mutation(node, cmd, argc >= 3 ? argv[2] : NULL);

  if (strcmp(cmd, "state") == 0) {
    if (argc < 3) {
      _print_state_usage();
      return CLI_ERR_ARGS;
    }
    const char* sub = argv[2];
    if (strcmp(sub, "show") == 0)      return cli_cmd_state_show(node);
    if (strcmp(sub, "items") == 0)     return cli_cmd_state_items(node);
    if (strcmp(sub, "policies") == 0)  return cli_cmd_state_policies(node);
    if (strcmp(sub, "config") == 0)    return cli_cmd_state_config(node);
    if (strcmp(sub, "accept-unverified") == 0)
      return cli_cmd_state_accept_unverified(node);
    if (strcmp(sub, "migrate") == 0) return cli_cmd_machine_migrate(node);
    printf("Unknown state subcommand: %s\n", sub);
    _print_state_usage();
    return CLI_ERR_ARGS;
  }

  if (strcmp(cmd, "machine") == 0) {
    if (argc < 3) {
      _print_machine_usage();
      return CLI_ERR_ARGS;
    }
    const char* machine_sub = argv[2];
    if (strcmp(machine_sub, "blueprint") == 0) {
      if (argc < 4) {
        _print_machine_usage();
        return CLI_ERR_ARGS;
      }
      return _dispatch_machine_blueprint(node, argc, argv);
    }
    if (strcmp(machine_sub, "spawn") == 0) {
      if (argc < 4) {
        printf("Usage: machine spawn <file.cbp>\n");
        return CLI_ERR_ARGS;
      }
      return _machine_cmd_spawn(node, argv[3]);
    }
    if (strcmp(machine_sub, "children") == 0) {
      return _machine_cmd_children(node);
    }
    if (strcmp(machine_sub, "dissolve") == 0) {
      if (argc < 4) {
        printf("Usage: machine dissolve <child_id>\n");
        return CLI_ERR_ARGS;
      }
      return _machine_cmd_child_targeted_op(node, machine_sub,
                                            CRABS_LINEAGE_OP_DISSOLVE,
                                            argv[3]);
    }
    if (strcmp(machine_sub, "withdraw") == 0) {
      if (argc < 4) {
        printf("Usage: machine withdraw <child_id>\n");
        return CLI_ERR_ARGS;
      }
      return _machine_cmd_child_targeted_op(node, machine_sub,
                                            CRABS_LINEAGE_OP_WITHDRAW_GENESIS,
                                            argv[3]);
    }
    if (strcmp(machine_sub, "revoke-attestation") == 0) {
      if (argc < 4) {
        printf("Usage: machine revoke-attestation <child_id>\n");
        return CLI_ERR_ARGS;
      }
      return _machine_cmd_child_targeted_op(node, machine_sub,
                                            CRABS_LINEAGE_OP_REVOKE_ATTESTATION,
                                            argv[3]);
    }
    if (strcmp(machine_sub, "attest") == 0) {
      if (argc < 6) {
        printf("Usage: machine attest <child_id> <user_id> <attributes>\n");
        printf("  attributes: comma-separated name:value pairs, e.g. tier:gold\n");
        return CLI_ERR_ARGS;
      }
      return _machine_cmd_attest(node, argv[3], argv[4], argv[5]);
    }
    if (strcmp(machine_sub, "tombstone") == 0) {
      if (argc < 4) {
        printf("Usage: machine tombstone <child_id>\n");
        return CLI_ERR_ARGS;
      }
      return _machine_cmd_tombstone(node, argv[3]);
    }
    if (strcmp(machine_sub, "accept-tombstone") == 0) {
      if (argc < 4) {
        printf("Usage: machine accept-tombstone <file>\n");
        return CLI_ERR_ARGS;
      }
      return _machine_cmd_accept_tombstone(node, argv[3]);
    }
    printf("Unknown machine subcommand: %s\n", machine_sub);
    _print_machine_usage();
    return CLI_ERR_ARGS;
  }

  if (strcmp(cmd, "user") == 0) {
    if (argc < 3) {
      _print_user_usage();
      return CLI_ERR_ARGS;
    }
    const char* sub = argv[2];
    if (strcmp(sub, "register") == 0) {
      if (argc < 5) {
        printf("Usage: user register <id> <pubkey_hex>\n");
        return CLI_ERR_ARGS;
      }
      return cli_cmd_user_register(node, argv[3], argv[4]);
    }
    if (strcmp(sub, "list") == 0)       return cli_cmd_user_list(node);
    if (strcmp(sub, "grant") == 0) {
      if (argc < 5) {
        printf("Usage: user grant <id> <role> [value]\n");
        return CLI_ERR_ARGS;
      }
      return cli_cmd_user_grant(node, argv[3], argv[4], argc > 5 ? argv[5] : NULL);
    }
    if (strcmp(sub, "revoke") == 0) {
      if (argc < 5) {
        printf("Usage: user revoke <id> <role>\n");
        return CLI_ERR_ARGS;
      }
      return cli_cmd_user_revoke(node, argv[3], argv[4]);
    }
    if (strcmp(sub, "suspend") == 0) {
      if (argc < 4) {
        printf("Usage: user suspend <id>\n");
        return CLI_ERR_ARGS;
      }
      return cli_cmd_user_suspend(node, argv[3]);
    }
    printf("Unknown user subcommand: %s\n", sub);
    _print_user_usage();
    return CLI_ERR_ARGS;
  }

  if (strcmp(cmd, "item") == 0) {
    if (argc < 3) {
      _print_item_usage();
      return CLI_ERR_ARGS;
    }
    const char* sub = argv[2];
    if (strcmp(sub, "add") == 0) {
      if (argc < 5) {
        printf("Usage: item add <name> <type>\n");
        return CLI_ERR_ARGS;
      }
      return cli_cmd_item_add(node, argv[3], argv[4]);
    }
    if (strcmp(sub, "list") == 0) return cli_cmd_item_list(node);
    if (strcmp(sub, "info") == 0) {
      if (argc < 4) {
        printf("Usage: item info <name>\n");
        return CLI_ERR_ARGS;
      }
      return cli_cmd_item_info(node, argv[3]);
    }
    printf("Unknown item subcommand: %s\n", sub);
    _print_item_usage();
    return CLI_ERR_ARGS;
  }

  if (strcmp(cmd, "raft") == 0) {
    if (argc < 3) {
      _print_raft_usage();
      return CLI_ERR_ARGS;
    }
    if (strcmp(argv[2], "attach") == 0) return cli_cmd_raft_attach(node, argc, argv);
    if (strcmp(argv[2], "status") == 0)  return cli_cmd_raft_status(node);
    printf("Unknown raft subcommand: %s\n", argv[2]);
    _print_raft_usage();
    return CLI_ERR_ARGS;
  }

  if (strcmp(cmd, "policy") == 0) {
    if (argc < 3) {
      _print_policy_usage();
      return CLI_ERR_ARGS;
    }
    if (strcmp(argv[2], "add") == 0) {
      if (argc < 5) {
        printf("Usage: policy add <operation> <expression>\n");
        return CLI_ERR_ARGS;
      }
      // A11-2 (defense in depth): the expression is exactly ONE argument.
      // Unquoted surplus words used to be silently dropped here, truncating
      // e.g. "role:admin OR role:member" to "role:admin" — a policy-
      // weakening footgun that also hits single-shot argv users (their own
      // shell already split the words). Refuse with a pointer to quoting.
      if (argc > 5) {
        printf("Error: 'policy add' takes exactly <operation> <expression>.\n"
               "  Quote expressions with spaces, e.g.: policy add myop "
               "\"role:admin OR role:member\"\n");
        return CLI_ERR_ARGS;
      }
      return cli_cmd_policy_add(node, argv[3], argv[4]);
    }
    printf("Unknown policy subcommand: %s\n", argv[2]);
    _print_policy_usage();
    return CLI_ERR_ARGS;
  }

  if (strcmp(cmd, "key") == 0) {
    if (argc < 3) {
      _print_key_usage();
      return CLI_ERR_ARGS;
    }
    const char* sub = argv[2];
    if (strcmp(sub, "import") == 0) {
      if (argc < 4) {
        printf("Usage: key import <hex|->\n");
        printf("       key import --scheme secp256k1|p384|mldsa65 "
               "[--public-key <pk_hex>] <hex|->\n");
        printf("  Default scheme: secp256k1 (the legacy 64-hex-char form).\n");
        printf("  p384: 96-hex-char secret; the public half is derived.\n");
        printf("  mldsa65: 8064-hex-char secret; pass the 3904-hex-char "
               "public half via --public-key.\n");
        return CLI_ERR_ARGS;
      }
      // Phase 3b Task 5a: scheme-aware options. The bare positional form
      // stays byte-identical legacy secp256k1 behavior.
      signature_scheme_e import_scheme = ECDSA_SECP256K1;
      const char* import_key_hex = NULL;
      const char* import_public_hex = NULL;
      for (int arg_index = 3; arg_index < argc; arg_index++) {
        if (strcmp(argv[arg_index], "--scheme") == 0) {
          if (arg_index + 1 >= argc) {
            printf("Error: --scheme needs a value "
                   "(secp256k1|p384|mldsa65).\n");
            return CLI_ERR_ARGS;
          }
          const char* scheme_word = argv[++arg_index];
          if (strcmp(scheme_word, "secp256k1") == 0) {
            import_scheme = ECDSA_SECP256K1;
          } else if (strcmp(scheme_word, "p384") == 0) {
            import_scheme = ECDSA_P384;
          } else if (strcmp(scheme_word, "mldsa65") == 0) {
            import_scheme = DILITHIUM_3;
          } else {
            printf("Error: unknown --scheme '%s' "
                   "(expected secp256k1, p384, or mldsa65).\n", scheme_word);
            return CLI_ERR_ARGS;
          }
        } else if (strcmp(argv[arg_index], "--public-key") == 0) {
          if (arg_index + 1 >= argc) {
            printf("Error: --public-key needs the public-half hex value.\n");
            return CLI_ERR_ARGS;
          }
          import_public_hex = argv[++arg_index];
        } else if (import_key_hex == NULL &&
                   (strcmp(argv[arg_index], "-") == 0 ||
                    argv[arg_index][0] != '-')) {
          import_key_hex = argv[arg_index];
        } else {
          printf("Error: unknown key import argument '%s'.\n",
                 argv[arg_index]);
          return CLI_ERR_ARGS;
        }
      }
      if (import_key_hex == NULL) {
        printf("Usage: key import <hex|->\n");
        printf("       key import --scheme secp256k1|p384|mldsa65 "
               "[--public-key <pk_hex>] <hex|->\n");
        return CLI_ERR_ARGS;
      }
      // Audit LOW: a private key on argv is visible in the process list
      // (ps/procfs) for the whole process lifetime. The stdin '-' form
      // avoids that exposure; keep the argv form working but steer
      // operators to the safe form with a one-time warning.
      if (strcmp(import_key_hex, "-") != 0) {
        fprintf(stderr,
                "WARNING: node key passed on the command line is readable "
                "via the process list; prefer: key import - (paste the hex "
                "on stdin).\n");
      }
      return cli_node_load_key_ex(node, import_scheme, import_key_hex,
                                  import_public_hex);
    }
    if (strcmp(sub, "generate") == 0)   return cli_cmd_key_generate();
    if (strcmp(sub, "refresh") == 0) {
      if (argc < 4) {
        printf("Usage: key refresh <user_id>\n");
        return CLI_ERR_ARGS;
      }
      return cli_cmd_key_refresh(node, argv[3]);
    }
    if (strcmp(sub, "revoke") == 0) {
      if (argc < 5) {
        printf("Usage: key revoke <user_id> <new_public_key_hex>\n");
        return CLI_ERR_ARGS;
      }
      return cli_cmd_key_revoke(node, argv[3], argv[4]);
    }
    printf("Unknown key subcommand: %s\n", sub);
    _print_key_usage();
    return CLI_ERR_ARGS;
  }

  if (strcmp(cmd, "op") == 0) {
    if (argc < 3) {
      _print_op_usage();
      return CLI_ERR_ARGS;
    }
    const char* sub = argv[2];
    if (strcmp(sub, "submit") == 0) {
      if (argc < 4) {
        printf("Usage: op submit <type> [payload_hex] [signer_id]\n");
        return CLI_ERR_ARGS;
      }
      return cli_cmd_op_submit(node, argv[3],
                                argc > 4 ? argv[4] : NULL,
                                argc > 5 ? argv[5] : NULL);
    }
    if (strcmp(sub, "define") == 0) {
      if (argc < 5) {
        printf("Usage: op define <op_type> <dedup_type> [tracker_path|flag_path|condition]\n");
        printf("  dedup_type: none|per_user|global|custom\n");
        printf("  For per_user: op define <op_type> per_user <tracker_path>\n");
        printf("  For global: op define <op_type> global <flag_path>\n");
        printf("  For custom: op define <op_type> custom <condition>\n");
        printf("  For none: op define <op_type> none\n");
        return CLI_ERR_ARGS;
      }
      // A11-2: the tracker_path/flag_path/condition is ONE argument; a
      // custom <condition> is an expression that may contain spaces. Refuse
      // surplus words (silent truncation changes the guard) with a pointer
      // to quoting.
      if (argc > 6) {
        printf("Error: 'op define' takes at most one "
               "tracker_path/flag_path/condition argument.\n"
               "  Quote a condition with spaces, e.g.: op define myop custom "
               "\"votes.count >= 3\"\n");
        return CLI_ERR_ARGS;
      }
      const char* path = argc > 5 ? argv[5] : NULL;
      bool dedup_valid = false;
      dedup_type_e dtype = _parse_dedup_type(argv[4], &dedup_valid);
      const char* tracker = NULL, *flag = NULL, *cond = NULL;
      if (dtype == DEDUP_PER_USER) tracker = path;
      else if (dtype == DEDUP_GLOBAL) flag = path;
      else if (dtype == DEDUP_CUSTOM) cond = path;
      return cli_cmd_op_define(node, argv[3], argv[4], tracker, flag, cond);
    }
    if (strcmp(sub, "check-dedup") == 0) {
      if (argc < 4) {
        printf("Usage: op check-dedup <op_type> [signer_id]\n");
        return CLI_ERR_ARGS;
      }
      return cli_cmd_op_check_dedup(node, argv[3],
                                      argc > 4 ? argv[4] : NULL);
    }
    printf("Unknown op subcommand: %s\n", sub);
    _print_op_usage();
    return CLI_ERR_ARGS;
  }

  if (strcmp(cmd, "compact") == 0) {
    return cli_cmd_compact(node);
  }

  if (strcmp(cmd, "time-source") == 0) {
    if (argc < 3) {
      _print_time_source_usage();
      return CLI_ERR_ARGS;
    }
    const char* time_source_sub = argv[2];
    if (strcmp(time_source_sub, "https") == 0) {
      return cli_cmd_time_source_https(node, argc > 3 ? argv[3] : NULL);
    }
    if (strcmp(time_source_sub, "system") == 0) {
      return cli_cmd_time_source_system(node);
    }
    if (strcmp(time_source_sub, "show") == 0) {
      return cli_cmd_time_source_show(node);
    }
    printf("Unknown time-source subcommand: %s\n", time_source_sub);
    _print_time_source_usage();
    return CLI_ERR_ARGS;
  }

  // Unreachable if all commands are handled above
  return CLI_ERR_ARGS;
}

// Audit A10-7b: shell line execution. One typed line = one dispatch against
// the caller's persistent node, so session state (loaded snapshot custody,
// imported seal key, accept-unverified acknowledgment, blueprint draft)
// survives across commands — unlike the single-shot argv path, which
// destroys the node at process exit.

// Command tokens per shell line, not counting argv[0]. Fixed-size so the
// REPL never allocates; a line with more tokens is REFUSED (not truncated,
// which could silently retarget a destructive command's arguments).
#define CLI_SHELL_MAX_TOKENS 32

static bool _cli_shell_is_space(char c) {
  return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

// Audit 11 A11-2: quote-aware tokenizer. The pre-fix whitespace split
// silently truncated quoted-looking input — `policy add myop role:admin OR
// role:member` installed the weakened policy "role:admin" and echoed only
// that. Grammar (kept minimal and documented in cli.h):
//   - Whitespace separates tokens while OUTSIDE a quote span.
//   - '"' or '\'' opens a no-split span: every byte up to the MATCHING
//     quote char belongs to the current token, whitespace included; the
//     quote chars themselves are stripped. The other quote kind inside a
//     span is an ordinary byte. A span that opens mid-token concatenates
//     with the adjacent text into one token ("ab"cd parses as: abcd).
//   - There are NO escape sequences: backslash is an ordinary byte.
//   - An unbalanced quote at end of line is REFUSED (CLI_ERR_ARGS): the
//     operator's intent is unreadable and dispatching a cut-off token could
//     retarget a destructive command.
//   - A token consisting entirely of an empty quoted span (e.g. "") is
//     REFUSED (CLI_ERR_ARGS): ambiguous intent, no command takes an empty
//     argument legitimately.
//   - More than CLI_SHELL_MAX_TOKENS tokens → REFUSED (never truncated).
// The parse runs in place: each emitted token is never longer than the input
// span consumed, so the write cursor never passes the read cursor.
static cli_result_e _cli_shell_tokenize(char* line, char** argv,
                                        int* token_count) {
  int count = 0;
  char* read = line;
  while (_cli_shell_is_space(*read)) read++;

  while (*read != '\0') {
    if (count >= CLI_SHELL_MAX_TOKENS) {
      // A 33rd token exists: refuse the whole line rather than dispatch a
      // truncated argument list. Routed to stderr (matching _run_shell's
      // per-line failure label) so the message does not land on stdout where
      // a scripted consumer might mistake it for command output.
      fprintf(stderr, "Error: too many tokens in one line (max %d).\n",
              CLI_SHELL_MAX_TOKENS);
      return CLI_ERR_ARGS;
    }
    char* token_begin = read;
    char* write = read;
    while (*read != '\0' && !_cli_shell_is_space(*read)) {
      if (*read == '"' || *read == '\'') {
        char quote = *read;
        read++;
        while (*read != '\0' && *read != quote) {
          *write++ = *read++;
        }
        if (*read == '\0') {
          fprintf(stderr, "Error: unbalanced quote in line.\n");
          return CLI_ERR_ARGS;
        }
        read++;  // consume the closing quote char
        continue;
      }
      *write++ = *read++;
    }
    if (write == token_begin) {
      fprintf(stderr,
              "Error: empty quoted token is ambiguous; remove it or give it "
              "content.\n");
      return CLI_ERR_ARGS;
    }
    // Skip the separator BEFORE terminating the token: for an unquoted
    // token `write` sits exactly on the separator char, and the '\0' would
    // otherwise clobber the whitespace the skip must consume.
    while (_cli_shell_is_space(*read)) read++;
    *write = '\0';
    argv[count] = token_begin;
    count++;
  }
  *token_count = count;
  return CLI_OK;
}

cli_result_e cli_shell_execute_line(cli_node_t* node, char* line,
                                     bool* should_exit) {
  if (node == NULL || line == NULL || should_exit == NULL) {
    return CLI_ERR_ARGS;
  }
  // Caller-visible contract: the flag is always written. Cleared here, set
  // only by the exit/quit branch below. Trailing tokens after exit/quit are
  // ignored — the operator's intent to leave the session is unambiguous.
  *should_exit = false;

  char* argv[CLI_SHELL_MAX_TOKENS + 1];
  argv[0] = (char*)"crabs_node";  // program name for dispatch usage messages
  int token_count = 0;
  cli_result_e tokenize_result = _cli_shell_tokenize(line, &argv[1],
                                                     &token_count);
  if (tokenize_result != CLI_OK) return tokenize_result;
  if (token_count == 0) return CLI_OK;  // blank line: no-op

  if (strcmp(argv[1], "exit") == 0 || strcmp(argv[1], "quit") == 0) {
    *should_exit = true;
    return CLI_OK;
  }

  return cli_dispatch(node, token_count + 1, argv);
}
