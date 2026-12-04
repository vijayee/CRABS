//
// Created by victor on 4/30/25.
//

#ifndef CRABS_ATTRIBUTE_MACHINE_H
#define CRABS_ATTRIBUTE_MACHINE_H

#include <stdint.h>
#include <stdbool.h>
#include "../CRABS/crabs.h"
#include "../CRABS/data_model.h"
#include "../Crypto/sig_scheme.h"

// The body of key_envelope_t lives in Crypto/crypto.h, which includes this
// header — a file-scope tag declaration avoids the include cycle.
struct key_envelope_t;

// ============================================================
// User Status (§8.2)
// ============================================================
typedef enum {
  USER_ACTIVE    = 0x00,
  USER_SUSPENDED = 0x01,
  USER_REVOKED   = 0x02
} user_status_e;

// ============================================================
// Attribute Value (§8.2)
// ============================================================
typedef struct {
  char     value[CRABS_MAX_POLICY_EXPR];
  char     verified_by[CRABS_MAX_USER_ID];
  uint64_t verified_at;
  uint64_t expires_at;  // 0 = no expiry
} attribute_value_t;

// ============================================================
// Temporary Attribute (Amendment 1, §7.1)
// ============================================================
typedef struct temp_attr_list_t {
  char     name[CRABS_MAX_POLICY_EXPR];
  char     value[CRABS_MAX_POLICY_EXPR];
  uint64_t issued_at;
  uint64_t expires_at;
  struct temp_attr_list_t* next;
} temp_attr_list_t;

// ============================================================
// Key Lifecycle States (v1.3 §9)
// ============================================================
typedef enum {
  KEY_ACTIVE    = 0x00,
  KEY_SUSPENDED = 0x01,
  KEY_REVOKED   = 0x02,
  KEY_EXPIRED   = 0x03
} key_status_e;

// ============================================================
// User Key (v1.3 Amendment 3, §4.1 + §9 Key Lifecycle)
// ============================================================
#define CRABS_MAX_KEY_ID       64
#define CRABS_MAX_KEY_LABEL    128
// CRABS_MAX_PUBLIC_KEY is NOT redefined here: the single source of truth is
// crypto_dispatch.h (2048 — the ML-DSA-65 public key fits; the previous
// local 512 redefinition collided across include orders and could never hold
// a seeded PQ scheme's key).
#define CRABS_MAX_KEYS_PER_USER 8

// Key id assigned to the bootstrap key that attribute_machine_register_user_ex
// installs in a fresh user's keyring. Key ids are unique WITHIN a user's
// keyring (user_key_find walks only that user's list) and ex-registration only
// runs on an empty keyring, so installation always succeeds there. A later
// user_key_register("bootstrap") on the same user is still possible and
// collides as a CRABS_ERR_DUPLICATE_OPERATION refusal — the id reserved for
// the bootstrap key, not an unreachable state.
#define CRABS_USER_BOOTSTRAP_KEY_ID "bootstrap"

typedef struct user_key_t {
  char                  key_id[CRABS_MAX_KEY_ID];
  signature_scheme_e    scheme;
  uint8_t               public_key[CRABS_MAX_PUBLIC_KEY];
  uint32_t              public_key_len;
  char                  label[CRABS_MAX_KEY_LABEL];
  uint64_t              registered_at;
  uint64_t              last_used_at;
  key_status_e          status;               // v1.3 §9: key lifecycle state
  uint64_t              expires_at;           // 0 = no expiry
  uint64_t              suspended_at;         // 0 = never suspended
  uint64_t              revoked_at;           // 0 = never revoked
  char                  predecessor_key_id[CRABS_MAX_KEY_ID]; // Key rotation chain
  struct user_key_t*    next;
} user_key_t;

// ============================================================
// User Record (§8.2 + v1.3 §4.1)
// ============================================================
typedef struct user_t {
  char               user_id[CRABS_MAX_USER_ID];
  attribute_value_t  attributes[CRABS_MAX_ATTRIBUTES];
  uint32_t           attribute_count;
  uint8_t            public_key[33];  // Legacy ECDSA key (backward compat)
  user_status_e      status;
  uint64_t           key_version;
  uint64_t           created_at;
  uint64_t           updated_at;
  temp_attr_list_t*  temp_attrs;
  // v1.3: Multi-key support
  user_key_t*        keys;                    // Linked list of registered keys
  char               default_key_id[CRABS_MAX_KEY_ID]; // Default signing key
  uint32_t           key_count;
  struct user_t*     next;
} user_t;

// ============================================================
// Attribute Machine (inherits state_t)
// ============================================================
typedef struct attribute_machine_t {
  state_t   base_state;
  user_t*   users;
  uint32_t  user_count;
  uint64_t  current_time_ms;  // Platform-injected time for temp attr expiry
  // A10-6 (runtime ONLY, never serialized): weak back-pointer to the parent
  // state whose resident-children registry currently holds THIS machine as a
  // spawned child (NULL when the machine is not resident anywhere). Set by the
  // lineage registry at spawn; cleared by lineage_resident_child_destroyed on
  // destroy, by __dissolve_machine__ on severance, and by
  // lineage_detach_resident_children when the owner state dies first.
  state_t*  lineage_owner_state;
} attribute_machine_t;

// ============================================================
// Attribute Machine Lifecycle
// ============================================================
attribute_machine_t* attribute_machine_create(const char* admin_id, const uint8_t admin_pk[33]);
// P2 Task 5: scheme-generic machine construction for a bootstrap admin whose
// registered identity is NOT the legacy fixed 33-byte secp256k1 form (e.g. a
// CLI machine minted with --node-key-scheme p384). admin_pk must be the
// EXACT registry size for sig_scheme AND pass the scheme's native validation
// (crypto_dispatch_validate_public_key) — NULL on any mismatch or unknown
// scheme. For ECDSA_SECP256K1 the identity is installed in the legacy
// user_t.public_key[33] slot with an EMPTY keyring (identical shape to
// attribute_machine_create); for any other scheme the fixed slot stays
// zeroed and the identity is installed as the admin's keyring default key
// (CRABS_USER_BOOTSTRAP_KEY_ID, the register_user_ex convention), so
// scheme-aware op verification resolves it through the keyring. Either way
// the new machine's runtime-only state carries crypto_config_default() (and
// installing the admin's identity as the state node key later syncs
// crypto_config.sig_write_scheme — see state_set_node_key_ex).
attribute_machine_t* attribute_machine_create_ex(const char* admin_id,
                                                 signature_scheme_e sig_scheme,
                                                 const uint8_t* admin_pk,
                                                 uint32_t admin_pk_len);
void                  attribute_machine_destroy(attribute_machine_t* am);
// Teardown for a SINGLE user record: frees its keyring and temporary
// attribute list, then the record itself. The shared body of
// attribute_users_destroy_all; also used by the v10 deserializer's
// per-entry failure cleanup (serialization.c).
void                  user_destroy(user_t* user);
void                  attribute_users_destroy_all(attribute_machine_t* am);

// Phase 3b Task 5b: keep the bootstrap admin's REGISTERED capability aligned
// with the machine's installed node identity. For the bootstrap admin those
// are the same key by design (the register_user H-1 exception — the admin's
// registered capability IS the node key), so every identity install that
// changes the key material must re-key the registration too, or the admin's
// signed ops would fail verify against the stale registered key.
//   - A secp256k1 identity + a keyring-LESS admin: the fixed 33-byte
//     user_t.public_key slot IS the registration; a differing installed
//     public half rewrites the slot (the attribute_machine_create mint
//     shape). No keyring is created — legacy unstamped ops keep working
//     (the pre-scheme-aware setNodeKey behavior).
//   - Everything else (a non-secp identity, or a secp identity onto an admin
//     who already carries a keyring): the identity installs as/into the
//     admin's CRABS_USER_BOOTSTRAP_KEY_ID keyring key — created when
//     missing, updated in place when present. A key under a temporary hold
//     (SUSPENDED or EXPIRED) is re-activated and its expiry cleared — fresh
//     custody supersedes the hold — while a REVOKED key refuses the re-key
//     outright with CRABS_ERR_KEY_REVOKED (revocation is terminal; a re-key
//     must not silently revive terminated custody — rotation is the
//     remediation path). The default pointer is forced to the bootstrap key
//     only when unset; a live non-bootstrap default the admin set stays
//     untouched. NOTE the R7-04 consequence: an admin WITH a keyring can no
//     longer authorize UNSTAMPED legacy ops — the scheme-tagged seams stamp
//     sig_scheme instead.
// Requires an installed identity AND a registered bootstrap admin; any other
// shape refuses without touching the registry. The H-1 exclusivity does NOT
// apply here (bootstrap-admin exception, same key by design).
crabs_error_e attribute_machine_admin_track_node_identity(attribute_machine_t* am);

// ============================================================
// User Operations (§8.4)
// ============================================================
crabs_error_e attribute_machine_register_user(attribute_machine_t* am, const char* user_id,
                                               const uint8_t public_key[33],
                                               const char* initial_attrs);

// Snapshot v20 (PQ identity): scheme-generic user registration. The public key
// must be the EXACT registry size for `sig_scheme` and pass
// crypto_dispatch_validate_public_key — unknown schemes (unregistered, or
// registered without a dispatch validator) refuse exactly like a size
// mismatch. The key is stored in the user's keyring as their bootstrap default
// key (CRABS_USER_BOOTSTRAP_KEY_ID, made default per user_key_register's
// first-key rule). For ECDSA_SECP256K1 the legacy user_t.public_key[33] slot
// is ALSO filled with the same identity bytes register_user would install —
// but the two paths are NOT interchangeable for operation signing: an
// ex-registered user always carries the bootstrap keyring key, and the legacy
// op path (R7-04, crypto.c _verify_user_signature) refuses legacy-scheme ops
// once the keyring is non-empty, so such a user must sign via key_id+scheme
// where a register_user user can still use the fixed-slot legacy path. This
// divergence is intentional and fail-closed. For every other scheme
// the legacy slot stays zero-filled — the non-secp identity lives only in the
// keyring, which the v1.3 verify path (crypto_verify_operation_auth_v2,
// key_id + scheme) resolves. Consequence (fail closed): a non-secp user has no
// legacy ECIES recipient key, so v3 envelopes cannot be issued to them —
// crypto_key_envelope_create refuses. All other register_user discipline
// (unique safe user_id, privileged-attribute gate, H-1 node-key and
// cross-identity key exclusivity with the bootstrap-admin exception) applies.
crabs_error_e attribute_machine_register_user_ex(attribute_machine_t* am,
                                                  const char* user_id,
                                                  signature_scheme_e sig_scheme,
                                                  const uint8_t* public_key,
                                                  uint32_t public_key_len,
                                                  const char* initial_attrs);
crabs_error_e attribute_machine_grant_role(attribute_machine_t* am, const char* target_user,
                                            const char* role, const char* value,
                                            const char* signer_id);
crabs_error_e attribute_machine_self_assert(attribute_machine_t* am, const char* attribute,
                                              const char* value, const char* signer_id);
crabs_error_e attribute_machine_verify_identity(attribute_machine_t* am, const char* target_user,
                                                  const char* attribute, const char* value,
                                                  const char* signer_id);
// Audit follow-up (module-level gates): every user-mutating operation —
// grant, revoke_role, suspend, revoke_user — requires the signer to be an
// ACTIVE user holding the role:admin attribute. Previously revoke_role,
// suspend_user and revoke_user performed no signer check at all, so any
// caller with a reference to the attribute machine could decommission any
// user.
crabs_error_e attribute_machine_revoke_role(attribute_machine_t* am, const char* target_user,
                                              const char* role, const char* signer_id);
crabs_error_e attribute_machine_suspend_user(attribute_machine_t* am, const char* user_id,
                                               const char* signer_id);

// System-internal suspension for the key-compromise recovery flow
// (crypto_revoke_and_rotate): the NODE suspends the user while rotating
// their key, with no signing user behind the action. Bypasses the admin
// gate deliberately — use attribute_machine_suspend_user for all
// operator-driven suspensions. The caller supplies the change-event preview
// ("user suspended" vs "key-rotation suspension").
crabs_error_e attribute_machine_suspend_user_internal(attribute_machine_t* am,
                                                        const char* user_id,
                                                        const char* preview);

// R7-07: reactivate a SUSPENDED user after key-compromise recovery
// (crypto_revoke_and_rotate). Admin-authorized: the signer must be an active
// user holding the role:admin attribute. REVOKED users are terminal and cannot
// be reactivated. Does not bump key_version — the suspension during recovery
// already invalidated the old key, and the user's new key is bound to the
// current version.
crabs_error_e attribute_machine_activate_user(attribute_machine_t* am, const char* target_user,
                                               const char* signer_id);

// Audit H-C: revoke a user. Unlike suspend (recoverable), revocation is the
// terminal state — a revoked user cannot authorize, refresh, or be reactivated
// without re-registration. Sets user->status = USER_REVOKED. Admin-authorized:
// the signer must be an active user holding the role:admin attribute.
crabs_error_e attribute_machine_revoke_user(attribute_machine_t* am, const char* user_id,
                                              const char* signer_id);

// Audit H-C: inject the platform wall clock (ms) used for temporary-attribute
// expiry and key expiry. Without this, current_time_ms stays 0 and expired
// temp attributes are never pruned (they grant authority indefinitely).
// Platforms MUST call this before processing operations that depend on expiry.
void attribute_machine_set_time(attribute_machine_t* am, uint64_t now_ms);

// ============================================================
// Query Functions
// ============================================================
user_t*        attribute_machine_find_user(attribute_machine_t* am, const char* user_id);
bool           attribute_machine_user_has_role(user_t* user, const char* role);
attribute_value_t* attribute_machine_find_attribute(user_t* user, const char* name);

// Safe signer-id charset predicate (Audit M-C / N-2 rules, made public so
// lineage blueprint ids obey the same rules as registered signer ids —
// manifest keys and policy-text splices cannot inject condition-language
// operators). `id` must be NUL-terminated within CRABS_MAX_USER_ID.
bool attribute_machine_is_safe_user_id(const char* id);

// ============================================================
// Temporary Attributes (Amendment 1, §7.1)
// ============================================================
crabs_error_e attribute_machine_issue_temporary(attribute_machine_t* am, const char* attribute,
                                                  const char* value, const char* role,
                                                  uint64_t duration_ms);
uint32_t      attribute_machine_prune_expired_temporary(attribute_machine_t* am);

// ============================================================
// Key Ring Operations (v1.3 Amendment 3, §4.1 + §9 Key Lifecycle)
// ============================================================
user_key_t*   user_key_find(user_t* user, const char* key_id);
user_key_t*   user_key_find_active(user_t* user, signature_scheme_e scheme);
crabs_error_e user_key_register(user_t* user, const char* key_id,
                                 signature_scheme_e scheme,
                                 const uint8_t* public_key, uint32_t public_key_len,
                                 const char* label);
crabs_error_e user_key_revoke(user_t* user, const char* key_id);
crabs_error_e user_key_set_default(user_t* user, const char* key_id);
void          user_key_destroy_all(user_t* user);

// Key lifecycle operations (v1.3 §9)
crabs_error_e user_key_suspend(user_t* user, const char* key_id);
crabs_error_e user_key_activate(user_t* user, const char* key_id);
crabs_error_e user_key_rotate(user_t* user, const char* old_key_id,
                               const char* new_key_id, signature_scheme_e new_scheme,
                               const uint8_t* new_public_key, uint32_t new_public_key_len,
                               const char* new_label);
const char*   user_key_status_name(key_status_e status);

// Audit H-1: cross-identity public-key exclusivity. True when the key bytes
// are already registered by any user OTHER than `except_user_id` (legacy
// user slots and keyring entries both count). Call before accepting a
// registration or key rotation.
bool          attribute_machine_public_key_in_use(const attribute_machine_t* am,
                                                  const uint8_t* public_key,
                                                  uint32_t public_key_len,
                                                  const char* except_user_id);

// Audit M-2: consume an envelope's signed state_version. A user known to the
// machine refuses an envelope whose state_version is strictly LOWER than the
// highest version that user's key lineage has accepted (replay/rollback
// after revocation — CRABS_ERR_KEY_STALE); equal passes (idempotent
// re-import); a higher version advances the watermark monotonically. The
// caller must complete signature and expiry verification first.
crabs_error_e attribute_machine_envelope_import_gate(
    attribute_machine_t* am, struct key_envelope_t* envelope);

#endif // CRABS_ATTRIBUTE_MACHINE_H